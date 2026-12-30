//! Protect a signed timeout before releasing a funding transaction.
//! The wallet checks its own contract. A watcher gets one public transaction
//! and an independently authenticated digest. No height is cached.
use super::*;
use glyphteck_delivery::{
    local::{decode, encode},
    recovery::Backup,
};

/// A signed refund only authorizes one destination. Its witness reveals
/// the deposit script and the eventual return address to the watcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RefundTicket(pub [u8; 32]);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefundStatus {
    /// This branch has no confirmed funding output.
    Unavailable,
    /// The deposit needs this many more confirmations before relay.
    Waiting(u32),
    /// A competing claim is in the node's mempool.
    Competing(bitcoin::Txid),
    /// The refund passed this node's current admission checks.
    Ready,
    InMempool,
    /// The exact refund is confirmed. Track its output separately from the deposit.
    Returned(OutputState),
    /// Another transaction confirmed against the original deposit.
    OtherConfirmed(bitcoin::Txid),
}

/// The agreement supplies this script and the expected refund key, amount
/// and delay. None of these fields comes from the watcher.
pub(super) struct Terms {
    pub script: ScriptBuf,
    pub key: PublicKey,
    pub delay: u16,
    pub destination: [u8; 32],
}

pub(super) fn fee(script: &bitcoin::Script) -> u64 {
    let mut tx = spending(bitcoin::OutPoint::null(), vec![pay([0; 32], 0)]);
    tx.input[0].witness = Witness::from_slice(&[&[0; 73][..], &[], script.as_bytes()]);
    RATE * tx.vsize() as u64
}

impl Terms {
    pub fn template(&self, point: bitcoin::OutPoint, amount: u64) -> Result<Transaction> {
        ensure!(
            self.delay > 0 && amount <= Amount::MAX_MONEY.to_sat(),
            "invalid refund"
        );
        let value = amount
            .checked_sub(fee(&self.script))
            .context("unfunded refund")?;
        let out = pay(self.destination, value);
        ensure!(
            out.value >= out.script_pubkey.minimal_non_dust(),
            "dust refund"
        );
        let mut tx = spending(point, vec![out]);
        tx.input[0].sequence = Sequence::from_height(self.delay);
        Ok(tx)
    }

    pub fn sign(&self, source: &Coin, secret: &SecretKey) -> Result<Transaction> {
        let secp = Secp256k1::new();
        ensure!(
            PublicKey::from_secret_key(&secp, secret) == self.key,
            "wrong refund key"
        );
        let mut tx = self.template(source.point, source.sats())?;
        let sig =
            Signature::sighash_all(secp.sign_ecdsa(&message(&tx, &self.script, source)?, secret));
        tx.input[0].witness =
            Witness::from_slice(&[sig.to_vec().as_slice(), &[], self.script.as_bytes()]);
        Ok(tx)
    }

    pub fn retain(
        &self,
        backup: &Backup,
        source: &Coin,
        tx: &Transaction,
    ) -> Result<(RefundTicket, Vec<u8>)> {
        ensure!(
            tx.input.len() == 1 && tx.input[0].witness.len() == 3,
            "missing refund witness"
        );
        let sig = Signature::from_slice(&tx.input[0].witness[0])?;
        ensure!(
            sig.sighash_type == EcdsaSighashType::All,
            "incomplete refund signature"
        );
        let mut expected = self.template(source.point, source.sats())?;
        expected.input[0].witness =
            Witness::from_slice(&[sig.to_vec().as_slice(), &[], self.script.as_bytes()]);
        ensure!(&expected == tx, "different refund terms");
        Secp256k1::verification_only().verify_ecdsa(
            &message(tx, &self.script, source)?,
            &sig.signature,
            &self.key,
        )?;
        let bytes = encode(&(source, tx))?;
        ensure!(bytes.len() <= RefundTicket::LIMIT, "oversize refund");
        let saved: Vec<u8> = backup
            .reopen()?
            .remember("timed-refund", &encode(source)?, || Ok(bytes.clone()))?;
        ensure!(saved == bytes, "a different refund is already retained");
        RefundTicket::restore(backup, source)
    }
}

impl RefundTicket {
    const LIMIT: usize = 8192;

    fn digest(bytes: &[u8]) -> Self {
        Self(hash_domain(b"timed-refund/v1", &[bytes]))
    }

    /// Reopen the live decision without signing again. Keep its digest
    /// separately when delegating the signed bytes.
    pub fn restore(backup: &Backup, source: &Coin) -> Result<(Self, Vec<u8>)> {
        let bytes: Vec<u8> = backup
            .reopen()?
            .recall("timed-refund", &encode(source)?)?
            .context("missing retained refund")?;
        let ticket = Self::digest(&bytes);
        ensure!(&ticket.open(&bytes)?.0 == source, "wrong saved deposit");
        Ok((ticket, bytes))
    }

    pub(super) fn open(&self, bytes: &[u8]) -> Result<(Coin, Transaction)> {
        ensure!(
            bytes.len() <= Self::LIMIT && Self::digest(bytes) == *self,
            "wrong refund ticket"
        );
        let (source, tx): (Coin, Transaction) = decode(bytes)?;
        ensure!(encode(&(&source, &tx))? == bytes, "noncanonical refund");
        ensure!(
            tx.input.len() == 1
                && tx.output.len() == 1
                && tx.input[0].previous_output == source.point
                && tx.input[0].witness.len() == 3
                && tx.input[0].sequence.is_height_locked()
                && (1..=u16::MAX as u32).contains(&tx.input[0].sequence.0),
            "invalid refund path"
        );
        Ok((source, tx))
    }

    pub fn inspect(&self, node: &RegtestNode, bytes: &[u8]) -> Result<RefundStatus> {
        let tip = node.tip()?;
        let (source, tx) = self.open(bytes)?;
        let result = Self::observe(node, &source, &tx)?;
        ensure!(node.tip()? == tip, "refund branch changed");
        Ok(result)
    }

    fn observe(node: &RegtestNode, source: &Coin, tx: &Transaction) -> Result<RefundStatus> {
        use glyphteck_regtest::CoinHistory;
        let depth = match node.coin_history(source)? {
            CoinHistory::Missing => return Ok(RefundStatus::Unavailable),
            CoinHistory::Unspent(depth) => depth,
            CoinHistory::Spent(found) if &found != tx => {
                return Ok(RefundStatus::OtherConfirmed(found.compute_txid()));
            }
            CoinHistory::Spent(_) => {
                let state = OutputState::read(node, &Coin::at(tx, 0)?)?
                    .context("missing confirmed refund output")?;
                return Ok(RefundStatus::Returned(state));
            }
        };
        let inflight = node.pending_spends(&[source.point])?;
        if let Some(found) = inflight.spender(source.point) {
            return Ok(if found == tx {
                RefundStatus::InMempool
            } else {
                RefundStatus::Competing(found.compute_txid())
            });
        }
        let delay = tx.input[0].sequence.0;
        if depth < delay {
            return Ok(RefundStatus::Waiting(delay - depth));
        }
        let cost = source
            .sats()
            .checked_sub(tx.output[0].value.to_sat())
            .context("refund fee")?;
        node.check_spend(tx, cost)?;
        Ok(RefundStatus::Ready)
    }

    /// Only relay a mature, unopposed refund. Recheck after any chain change.
    pub fn relay(&self, node: &RegtestNode, bytes: &[u8]) -> Result<RefundStatus> {
        let status = self.inspect(node, bytes)?;
        if status != RefundStatus::Ready {
            return Ok(status);
        }
        let (source, tx) = self.open(bytes)?;
        node.admit(&tx, source.sats() - tx.output[0].value.to_sat())?;
        self.inspect(node, bytes)
    }
}
