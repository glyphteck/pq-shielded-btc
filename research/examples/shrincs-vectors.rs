//! Compare three implementations on the same public inputs. Each table has
//! its own reference revision. Only published test data is read.
use anyhow::{Context, Result, bail, ensure};
use bdk_wallet::shrincs::scheme::{PublicKey, verify};
use bitcoin::{Transaction, TxOut, consensus::deserialize};
use glyphteck_proof_research::shrincsnet::verify_hashstone_sample;
use serde::Deserialize;
use std::{
    env, fs,
    io::{BufWriter, Write},
    path::Path,
    process::{Command, Stdio},
};

struct Answer {
    key: Vec<u8>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    sig: Vec<u8>,
    expected: bool,
}

impl Answer {
    fn read(key: &str, msg: &str, ctx: &str, sig: &str, expected: bool) -> Result<Self> {
        Ok(Self {
            key: hex::decode(key)?,
            msg: hex::decode(msg)?,
            ctx: hex::decode(ctx)?,
            sig: hex::decode(sig)?,
            expected,
        })
    }

    fn historical(&self) -> bool {
        PublicKey::from_slice(&self.key).is_ok_and(|k| verify(&self.msg, &self.sig, &self.ctx, &k))
    }

    fn wallet(&self) -> bool {
        self.key
            .as_slice()
            .try_into()
            .is_ok_and(|key| shrincs_draft::verify(&self.msg, &self.sig, &self.ctx, key))
    }
}

fn historical(file: &Path) -> Result<Vec<Answer>> {
    let raw = fs::read_to_string(file)?;
    let mut lines = raw.lines();
    ensure!(lines.next() == Some("pubkey,message,ctx,signature,result,comment"));
    lines
        .map(|line| {
            // In these pinned tables only the last field may contain commas.
            let fields = line.splitn(6, ',').collect::<Vec<_>>();
            let [key, msg, ctx, sig, result, _] = fields.as_slice() else {
                bail!("incomplete vector")
            };
            let expected = match *result {
                "TRUE" => true,
                "FALSE" => false,
                _ => bail!("unrecognized answer"),
            };
            Answer::read(key, msg, ctx, sig, expected)
        })
        .collect()
}

fn upstream(file: &Path) -> Result<Vec<Answer>> {
    let raw = fs::read_to_string(file)?;
    let mut lines = raw.lines();
    ensure!(lines.next() == Some("seckey,pubkey,message,ctx,opt_rand,state_ctr,signature"));
    lines
        .map(|line| {
            let fields = line.split(',').collect::<Vec<_>>();
            let [_, key, msg, ctx, _, _, sig] = fields.as_slice() else {
                bail!("incomplete reference row")
            };
            Answer::read(key, msg, ctx, sig, true)
        })
        .collect()
}

#[derive(Deserialize)]
struct Cases {
    #[serde(rename = "_commit")]
    revision: String,
    cases: Vec<Case>,
}
#[derive(Deserialize)]
struct Case {
    pubkey: String,
    stateful: Vec<Example>,
    stateless: Example,
}
#[derive(Deserialize)]
struct Example {
    msg: String,
    sig: String,
}

fn extra(file: &Path) -> Result<Vec<Answer>> {
    let cases: Cases = serde_json::from_slice(&fs::read(file)?)?;
    ensure!(cases.revision == "72c56c18557e030ac49fe7ade8ba054685540d03");
    let mut rows = vec![];
    for case in cases.cases {
        for example in case.stateful.into_iter().chain([case.stateless]) {
            rows.push(Answer::read(
                &case.pubkey,
                &example.msg,
                "",
                &example.sig,
                true,
            )?);
        }
    }
    Ok(rows)
}

enum Profile {
    Historical,
    Current,
}

fn compare(
    verifier: &Path,
    label: &str,
    profile: Profile,
    rows: Vec<Answer>,
    counts: (usize, usize),
) -> Result<()> {
    let accepted = rows.iter().filter(|a| a.expected).count();
    ensure!(
        (accepted, rows.len() - accepted) == counts,
        "incomplete vector set"
    );
    let mut child = Command::new(verifier)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    {
        let mut pipe = BufWriter::new(child.stdin.take().context("verifier input")?);
        for a in &rows {
            for field in [&a.key, &a.msg, &a.ctx, &a.sig] {
                pipe.write_all(&u32::try_from(field.len())?.to_le_bytes())?;
                pipe.write_all(field)?;
            }
        }
        pipe.flush()?;
    }
    let output = child.wait_with_output()?;
    ensure!(
        output.status.success() && output.stdout.len() == rows.len(),
        "missing C++ answers"
    );

    let mut differences = vec![];
    for (i, (a, node)) in rows.iter().zip(output.stdout).enumerate() {
        let historical = a.historical();
        let wallet = a.wallet();
        ensure!(
            node == if wallet { b'1' } else { b'0' },
            "wallet and node differ on {label} row {}",
            i + 1
        );
        let reference = match profile {
            Profile::Historical => historical,
            Profile::Current => wallet,
        };
        ensure!(
            reference == a.expected,
            "unexpected {label} answer at row {}",
            i + 1
        );
        if historical != wallet {
            differences.push(i + 1);
        }
    }
    println!(
        "{label}   {} accepts, {} rejects in reference   wallet and Hashstone agree on {}   BDK differences {differences:?}",
        counts.0,
        counts.1,
        rows.len()
    );
    Ok(())
}

#[derive(Deserialize)]
struct Spend {
    tx: String,
    index: usize,
    prevouts: Vec<String>,
    success: Option<Unlock>,
}

#[derive(Deserialize)]
struct Unlock {
    #[serde(rename = "scriptSig")]
    script_sig: String,
    witness: Vec<String>,
}

// The two single-key P2MR examples exercise both signing modes. This reader
// handles only this profile, not arbitrary scripts in the upstream table.
fn hashstone(file: &Path) -> Result<()> {
    use shrincs_draft::params::{SF_SIGNATURE_SIZE_MIN, SL_SIGNATURE_SIZE};
    let cases: Vec<Spend> = serde_json::from_slice(&fs::read(file)?)?;
    for (index, size, marker) in [
        (86, SF_SIGNATURE_SIZE_MIN, 0xfe),
        (87, SL_SIGNATURE_SIZE, 0xff),
    ] {
        let case = cases.get(index).context("missing Hashstone example")?;
        let answer = case.success.as_ref().context("missing witness")?;
        ensure!(answer.script_sig.is_empty() && case.index == 0 && case.prevouts.len() == 1);
        let prev: TxOut = deserialize(&hex::decode(&case.prevouts[0])?)?;
        let mut tx: Transaction = deserialize(&hex::decode(&case.tx)?)?;
        ensure!(tx.input.len() == 1 && tx.input[0].witness.is_empty());
        for item in &answer.witness {
            tx.input[0].witness.push(hex::decode(item)?);
        }
        verify_hashstone_sample(&tx, &prev)?;
        let sig = &tx.input[0].witness[0];
        ensure!(sig.len() == size && sig[0] == marker);
        println!("Hashstone P2MR index {index}   {size} signature bytes   verified");
    }
    Ok(())
}

/// Only public output data is passed by the independent Core reader.
/// This does not enroll any of the example scripts in a funded wallet.
fn addresses() -> Result<()> {
    use bitcoin::{Address, Network, ScriptBuf};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Output {
        root: String,
        script: String,
        address: String,
    }
    let outputs: Vec<Output> = serde_json::from_reader(std::io::stdin().lock())?;
    ensure!(outputs.len() == 14, "missing BIP 360 constructions");
    for output in &outputs {
        let mut root = [0; 32];
        hex::decode_to_slice(&output.root, &mut root)?;
        let script = ScriptBuf::from_bytes(glyphteck_payments::p2mr(root));
        ensure!(
            hex::encode(script.as_bytes()) == output.script,
            "wrong P2MR script"
        );
        let address = Address::from_script(&script, Network::Bitcoin)?;
        ensure!(
            address.to_string() == output.address && address.script_pubkey() == script,
            "wrong P2MR address"
        );
    }
    println!(
        "BIP 360   {} wallet outputs and addresses   verified",
        outputs.len()
    );
    Ok(())
}

fn main() -> Result<()> {
    let files = env::args_os().skip(1).collect::<Vec<_>>();
    let [verifier, standard, long, old, new, additional, spends] = files.as_slice() else {
        bail!("run python3 research/run.py vectors")
    };
    addresses()?;
    let node = Path::new(verifier);
    use Profile::{Current, Historical};
    compare(
        node,
        "9a04e76 standard",
        Historical,
        historical(Path::new(standard))?,
        (66, 90),
    )?;
    compare(
        node,
        "9a04e76 long",
        Historical,
        historical(Path::new(long))?,
        (2, 8),
    )?;
    compare(
        node,
        "historical upstream",
        Historical,
        upstream(Path::new(old))?,
        (6, 0),
    )?;
    compare(
        node,
        "72c56c1 upstream",
        Current,
        upstream(Path::new(new))?,
        (6, 0),
    )?;
    compare(
        node,
        "72c56c1 additional",
        Current,
        extra(Path::new(additional))?,
        (59, 0),
    )?;
    hashstone(Path::new(spends))
}
