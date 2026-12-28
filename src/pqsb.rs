//! native segwit, one single-use PQSB lock per coin. only creation needs python.
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, OutPoint, Script, ScriptBuf, Transaction, TxOut, WScriptHash,
    consensus::{deserialize, encode::serialize_hex},
    hashes::Hash as _,
    secp256k1::PublicKey,
    transaction::Version,
};
pub(crate) use glyphteck_delivery::recovery::Backup as KeyBackup;
use glyphteck_regtest::{Coin, spending};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use std::{
    collections::HashSet,
    io::Write,
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

// Upper bound for the level-85 tag witness, excluding the transaction's marker and flag.
const WITNESS_BYTES: usize = 3929;
const LOCK_BYTES: usize = 2036;
const TEMPLATE_SHA256: &str = "2594012feda038c8e3bef284095f4e3cf1a1a8951b1668a32036bb691548b478";
pub(crate) const RATE: u64 = 2;
pub(crate) type Destination = [u8; 32];

pub(crate) fn pay(to: Destination, sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array(to)),
    }
}

pub(crate) fn destination(output: &TxOut) -> Result<Destination> {
    let script = &output.script_pubkey;
    ensure!(script.is_p2wsh(), "expected native P2WSH");
    Ok(script.as_bytes()[2..].try_into()?)
}

pub(crate) fn fee(outputs: &[TxOut]) -> u64 {
    fee_share(1, outputs)
}

/// Divide the worst-case fee evenly. Each contributor pays the same integer sats.
pub(crate) fn fee_share(count: usize, outputs: &[TxOut]) -> u64 {
    let mut skeleton = spending(OutPoint::null(), outputs.to_vec());
    skeleton.input.resize(count, Default::default());
    let weight = 4 * skeleton.base_size() + 2 + WITNESS_BYTES * count;
    (RATE * weight.div_ceil(4) as u64).div_ceil(count as u64)
}

pub(crate) fn verify_payment(coin: &Coin, tx: &Transaction, outputs: &[TxOut]) -> Result<u64> {
    verify_inputs(std::slice::from_ref(coin), tx, outputs, Purpose::Individual)
}

/// All contributions commit to every output. The final receipt also checks the
/// agreed roster against the actual previous outputs and the exact fee shares.
pub(crate) fn verify_inputs(
    coins: &[Coin],
    tx: &Transaction,
    outputs: &[TxOut],
    purpose: Purpose,
) -> Result<u64> {
    ensure!(
        !coins.is_empty() && coins.len() == tx.input.len() && tx.output == outputs,
        "payment changed"
    );
    // Even a sole funder signs the complete distribution with its reserve key.
    let (version, mode) = match purpose {
        Purpose::Individual => {
            ensure!(coins.len() == 1, "expected an independent spend");
            (Version::TWO, 1)
        }
        Purpose::Joint => (Version::ONE, 0x81),
    };
    ensure!(tx.version == version, "unexpected transaction version");
    let mut available = 0u64;
    for (coin, input) in coins.iter().zip(&tx.input) {
        ensure!(
            input.previous_output == coin.point && input.script_sig.is_empty(),
            "unexpected spend source"
        );
        check_witness(coin, &input.witness, mode)?;
        available = available
            .checked_add(coin.sats())
            .context("input overflow")?;
    }
    let cost = outputs.iter().try_fold(available, |sum, out| {
        sum.checked_sub(out.value.to_sat())
            .context("unfunded outputs")
    })?;
    ensure!(
        tx.weight().to_wu() <= 400_000,
        "transaction exceeds standard weight"
    );
    ensure!(
        cost == fee_share(coins.len(), outputs) * coins.len() as u64
            && cost >= RATE * tx.vsize() as u64,
        "unexpected fee {cost} for {} vB",
        tx.vsize()
    );
    Ok(cost)
}

fn check_witness(coin: &Coin, w: &bitcoin::Witness, mode: u8) -> Result<()> {
    // One signature, three tags, nine groups of five items and the script.
    ensure!(
        w.len() == 50
            && w[0].last() == Some(&mode)
            && (4..49)
                .step_by(5)
                .all(|i| w[i].last() == Some(&mode) && w[i + 2].last() == Some(&mode)),
        "unexpected signature commitment"
    );
    let script = Script::from_bytes(w.last().context("missing witness")?);
    ensure!(
        script.to_p2wsh() == coin.output.script_pubkey,
        "wrong spend script"
    );
    Ok(())
}

/// Local block discovery, including sweeps with no payment marker. No
/// address or wallet-specific query is needed. A matching public script
/// alone says nothing about who authorized the transaction.
pub(crate) fn reveals_lock(tx: &Transaction) -> bool {
    tx.input.iter().any(|input| {
        input.witness.last().is_some_and(|script| {
            script.len() == LOCK_BYTES && LockSet::default().check(script).is_ok()
        })
    })
}

/// Normalize only public variable bytes of TagLock.level(85). Every opcode,
/// push length, gate and signature check is pinned by the template digest.
#[derive(Default)]
pub(crate) struct LockSet {
    seen: HashSet<[u8; 20]>,
    keys: HashSet<PublicKey>,
}

impl LockSet {
    pub fn check(&mut self, bytes: &[u8]) -> Result<Destination> {
        ensure!(bytes.len() == LOCK_BYTES, "unexpected PQSB script length");
        let mut template = bytes.to_vec();
        for push in template[..82 * 21].as_chunks_mut::<21>().0 {
            let commitment: [u8; 20] = push[1..].try_into()?;
            ensure!(self.seen.insert(commitment), "repeated PQSB commitment");
            push[1..].fill(0);
        }
        let start = bytes.len() - 34;
        let key = &mut template[start..start + 33];
        ensure!(
            self.keys.insert(PublicKey::from_slice(key)?),
            "repeated signing key"
        );
        key.fill(0);
        ensure!(
            hex::encode(Sha256::digest(&template)) == TEMPLATE_SHA256,
            "wrong PQSB template"
        );
        Ok(Script::from_bytes(bytes).wscript_hash().to_byte_array())
    }
}

#[derive(Deserialize)]
struct PublicScript {
    script: String,
    sighash: u8,
}

#[derive(Serialize)]
pub(crate) struct Request {
    sats: u64,
    tx: String,
}

impl Request {
    pub(crate) fn new(coin: &Coin, draft: &Transaction) -> Self {
        Self {
            sats: coin.sats(),
            tx: serialize_hex(draft),
        }
    }

    pub(crate) fn intent(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }
}

fn signer(operation: &str) -> Command {
    let mut cmd = Command::new("python3");
    cmd.args([
        "-I",
        "-B",
        concat!(env!("CARGO_MANIFEST_DIR"), "/signer.py"),
        operation,
    ]);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped());
    cmd
}

/// The signature mode is committed before the script receives value.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) enum Purpose {
    Individual,
    Joint,
}

/// Every one-time key has an encrypted backup and a separate live decision.
pub(crate) struct Key {
    pub script: ScriptBuf,
    backup: KeyBackup,
}

impl Key {
    pub fn issue(
        store: &glyphteck_delivery::recovery::Store,
        label: &str,
        purpose: Purpose,
    ) -> Result<Self> {
        let backup = store.record(label, || {
            let output = signer(match purpose {
                Purpose::Individual => "generate",
                Purpose::Joint => "generate-joint",
            })
            .output()
            .context("run python3 prepare.py first")?;
            ensure!(
                output.status.success(),
                "could not generate a regtest PQSB lock"
            );
            Ok(Zeroizing::new(output.stdout))
        })?;
        let public: PublicScript = serde_json::from_slice(&backup.reopen()?.recover()?)?;
        let mode = match purpose {
            Purpose::Joint => 0x81,
            Purpose::Individual => 1,
        };
        ensure!(
            public.sighash == mode,
            "restored coin has a different spending purpose"
        );
        Self::from_parts(backup, hex::decode(public.script)?)
    }

    pub fn restore(backup: KeyBackup) -> Result<Self> {
        let state = backup.reopen()?.recover()?;
        let raw: String = invoke("restore", &state, None)?;
        Self::from_parts(backup, hex::decode(raw)?)
    }

    fn from_parts(backup: KeyBackup, bytes: Vec<u8>) -> Result<Self> {
        LockSet::default().check(&bytes)?;
        Ok(Self {
            script: ScriptBuf::from_bytes(bytes),
            backup,
        })
    }

    pub fn backup(self) -> KeyBackup {
        self.backup
    }

    pub fn address(&self) -> Destination {
        self.script.wscript_hash().to_byte_array()
    }

    fn request(&self, coin: &Coin, draft: &Transaction) -> Result<Request> {
        ensure!(
            self.address() == destination(&coin.output)?
                && draft.input.len() == 1
                && draft.input[0].previous_output == coin.point
                && draft.input[0].witness.is_empty()
                && draft.input[0].script_sig.is_empty(),
            "wrong input for signer"
        );
        Ok(Request::new(coin, draft))
    }

    /// A completed transaction can have descendants. If the signing call was
    /// interrupted there are no bytes to publish yet. The ordinary signing
    /// path checks the exact saved intent before it can invoke the signer.
    pub fn completed(&self) -> Result<Option<Transaction>> {
        completed(&self.backup)
    }

    pub fn prepare(&self, coin: &Coin, draft: &Transaction) -> Result<Option<u32>> {
        ensure!(draft.version == Version::ONE);
        let request = self.request(coin, draft)?;
        let record = self.backup.reopen()?;
        record.remember(&draft_slot(draft), &request.intent()?, || {
            // Any draft that could have reached this key's signing
            // decision already has a preparation record. Never start
            // fresh work for an incompatible refund or payout.
            ensure!(
                record.signing_state()? == glyphteck_delivery::recovery::SigningState::Unused,
                "key already committed, resume the original operation"
            );
            invoke("prepare", &record.recover()?, Some(&request))
        })
    }

    fn publish(&self, coin: &Coin, draft: &Transaction) -> Result<Transaction> {
        let req = self.request(coin, draft)?;
        let intent = req.intent()?;
        let signed = self.backup.reopen()?.decide(&intent, |state| {
            let raw: String = invoke("sign", state, Some(&req))?;
            let bytes = hex::decode(raw)?;
            let mut tx: Transaction = deserialize(&bytes)?;
            if draft.version == Version::ONE {
                ensure!(tx.input.len() == 1, "unexpected contribution");
                check_witness(coin, &std::mem::take(&mut tx.input[0].witness), 0x81)?;
                ensure!(tx == *draft, "contribution changed");
            } else {
                verify_payment(coin, &tx, &draft.output)?;
            }
            Ok(bytes)
        })?;
        Ok(deserialize(&signed)?)
    }

    pub fn contribute(&self, coin: &Coin, draft: &Transaction) -> Result<bitcoin::Witness> {
        ensure!(draft.version == Version::ONE);
        let mut tx = self.publish(coin, draft)?;
        Ok(std::mem::take(&mut tx.input[0].witness))
    }

    pub fn sign(self, coin: &Coin, outputs: Vec<TxOut>) -> Result<Transaction> {
        self.publish(coin, &spending(coin.point, outputs))
    }
}

pub(crate) enum Readiness {
    Untried,
    Rejected,
    Ready(u32),
}

pub(crate) fn draft_slot(draft: &Transaction) -> String {
    format!("draft-{}", draft.compute_txid())
}

/// Read the local readiness journal without invoking the signer.
pub(crate) fn readiness(key: &KeyBackup, coin: &Coin, draft: &Transaction) -> Result<Readiness> {
    let request = Request::new(coin, draft).intent()?;
    let record = key.reopen()?;
    Ok(match record.recall(&draft_slot(draft), &request)? {
        None => Readiness::Untried,
        Some(None) => Readiness::Rejected,
        Some(Some(sequence)) => {
            // A refund could have committed this reserve after preparation.
            // A cached result alone says nothing about its present authority.
            let mut selected = draft.clone();
            selected.input[0].sequence = bitcoin::Sequence(sequence);
            let intent = Request::new(coin, &selected).intent()?;
            ensure!(
                record.signing_state_for(&intent)?.is_some(),
                "key committed to another spend"
            );
            Readiness::Ready(sequence)
        }
    })
}

#[test]
fn a_committed_key_can_only_reopen_a_cached_preparation() -> Result<()> {
    let key = Key {
        script: ScriptBuf::new(),
        backup: KeyBackup::new(b"no signing key")?,
    };
    let coin = Coin {
        point: OutPoint::null(),
        output: pay(key.address(), 50_000),
    };
    let mut draft = spending(coin.point, vec![pay([5; 32], 40_000)]);
    draft.version = Version::ONE;
    let record = key.backup.reopen()?;
    let request = key.request(&coin, &draft)?.intent()?;
    record.remember(&draft_slot(&draft), &request, || Ok(Some(12_u32)))?;
    let mut chosen = draft.clone();
    chosen.input[0].sequence = bitcoin::Sequence(12);
    let intent = key.request(&coin, &chosen)?.intent()?;
    assert!(
        record
            .decide(&intent, |_| anyhow::bail!("interrupted"))
            .is_err()
    );
    assert_eq!(key.prepare(&coin, &draft)?, Some(12));
    assert!(matches!(
        readiness(&key.backup, &coin, &draft)?,
        Readiness::Ready(12)
    ));
    draft.output[0] = pay([6; 32], 40_000);
    let error = key.prepare(&coin, &draft).unwrap_err();
    assert!(error.to_string().contains("already committed"));
    Ok(())
}

/// Reopen only the public result. No signer, key import or new decision.
pub(crate) fn completed(backup: &KeyBackup) -> Result<Option<Transaction>> {
    use glyphteck_delivery::recovery::SigningState;
    match backup.reopen()?.signing_state()? {
        SigningState::Signed(bytes) => Ok(Some(deserialize(&bytes)?)),
        SigningState::Unused | SigningState::Pending => Ok(None),
    }
}

/// Private input travels only over an inherited pipe. The child returns public
/// script/transaction bytes, or a local readiness result before signing.
fn invoke<T: DeserializeOwned>(op: &str, state: &[u8], request: Option<&Request>) -> Result<T> {
    let start = std::time::Instant::now();
    let mut child = signer(op).stdin(Stdio::piped()).spawn()?;
    let mut pipe = child.stdin.take().context("signer pipe")?;
    let sent = (|| -> Result<()> {
        pipe.write_all(state)?;
        pipe.write_all(b"\n")?;
        if let Some(req) = request {
            serde_json::to_writer(&mut pipe, req)?;
        }
        Ok(())
    })();
    drop(pipe);
    let out = child.wait_with_output()?;
    sent?;
    ensure!(out.status.success(), "regtest PQSB {op} failed");
    if request.is_some() {
        eprintln!("PQSB {op} finished in {:.1?}", start.elapsed());
    }
    Ok(serde_json::from_slice(&out.stdout)?)
}
