//! Fixed-width P2WSH and taproot publication on unmodified Bitcoin Core.
//! Each parent pays a reserve and any service output before its fixed rewards.
//! Anyone revealing a script can spend its reward. Never lock principal in it.
//! No payment authority is attached to these reveals.
mod layout;
mod program;
use crate::{
    StockRound,
    chain::Chain,
    ledger::hash_domain,
    plan::Terms,
    pqsb::{RATE, destination, fee, pay},
    settlement::{SERVICE, data},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    OutPoint, Script, Transaction, TxIn, TxOut, absolute::LockTime, script::Instruction,
    transaction::Version,
};
use glyphteck_regtest::Coin;
pub(crate) use layout::Layout;
pub use layout::{Carrier, Padding, Publisher};
use program::Opening;
use std::collections::{HashMap, HashSet};

const DOMAIN: &[u8; 4] = b"gsw1";
pub(crate) const PIECE: usize = 3_500;
pub(crate) const COUNT: usize = 28;

#[cfg(test)]
#[path = "../tests/rounds/witness.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/rounds/measurement.rs"]
mod measurement;

fn reveal(digest: &[u8; 32], fragment: usize, input: Vec<TxIn>) -> Result<Transaction> {
    let marker = [DOMAIN.as_slice(), &[u8::try_from(fragment)?], digest].concat();
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output: vec![data(marker)?],
    };
    ensure!(
        (1..=COUNT).contains(&tx.input.len()) && tx.weight().to_wu() <= 400_000,
        "invalid reveal size"
    );
    Ok(tx)
}

fn input(previous_output: OutPoint, opening: Opening) -> TxIn {
    TxIn {
        previous_output,
        witness: opening.witness,
        ..TxIn::default()
    }
}

fn piece_digest(input: &TxIn) -> Option<[u8; 32]> {
    let script = Script::from_bytes(input.witness.iter().next()?);
    let Instruction::PushBytes(header) = script.instructions_minimal().nth(2)?.ok()? else {
        return None;
    };
    let bytes = header.as_bytes().strip_prefix(DOMAIN)?;
    bytes.get(2..)?.try_into().ok()
}

/// Discovery is deliberately broader than verification. A match is only
/// a candidate until we have checked the spend graph and all the proofs.
pub(crate) fn candidate(tx: &Transaction) -> bool {
    (tx.input.len() == 1
        && tx.output.len() >= 2
        && tx.output[0].script_pubkey.is_p2wsh()
        && Layout::from_parent(tx).is_ok())
        || tx.input.iter().any(|input| piece_digest(input).is_some())
}

fn marker(tx: &Transaction) -> Result<[u8; 32]> {
    let bytes = glyphteck_regtest::read_data(tx)?;
    ensure!(
        bytes.len() == DOMAIN.len() + 1 + 32 && bytes.starts_with(DOMAIN),
        "invalid reveal marker"
    );
    Ok(bytes[DOMAIN.len() + 1..].try_into()?)
}

/// Verify a scheduled data-only spend independently of the final proof.
pub(crate) fn verify_reveal(
    tx: &Transaction,
    sources: &[Coin],
    fragment: usize,
    terms: Terms,
) -> Result<u64> {
    let range = terms.range(fragment)?;
    ensure!(
        sources.len() == range.len() && tx.input.len() == range.len(),
        "wrong reveal width"
    );
    let digest = marker(tx)?;
    let layout = terms.layout;
    let budget = layout.reveal_fee(range.len())?;
    let amounts = layout.rewards()?;
    for (index, (entry, coin)) in range.zip(tx.input.iter().zip(sources)) {
        ensure!(
            entry.previous_output == coin.point
                && coin.output.value == amounts[index % layout.pieces()],
            "wrong reveal input"
        );
        let mut bytes = vec![0; layout.width()];
        layout.extract(&digest, index, entry, &coin.output, &mut bytes)?;
        ensure!(
            entry.sequence == bitcoin::Sequence::MAX,
            "unexpected reveal sequence"
        );
    }
    ensure!(
        *tx == reveal(&digest, fragment, tx.input.clone())? && RATE * tx.vsize() as u64 == budget,
        "unexpected reveal transaction"
    );
    Ok(budget)
}

/// The original padded transcript, split without dropping any delivery data.
pub struct WitnessPlan {
    pub(crate) terms: Terms,
    bytes: Vec<u8>,
    digest: [u8; 32],
}

impl WitnessPlan {
    pub(crate) fn new(terms: Terms, bytes: Vec<u8>) -> Result<Self> {
        ensure!(bytes.len() == terms.capacity(), "wrong transcript length");
        let digest = hash_domain(b"transcript", &[&bytes]);
        Ok(Self {
            terms,
            bytes,
            digest,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Use outpoints, not reveal order or the recipient of a reward. Require
    /// every piece, even when the fee-paying spends are split or repackaged.
    pub(crate) fn from_spends<'a>(
        terms: Terms,
        parents: &[Transaction],
        spends: impl Iterator<Item = &'a Transaction> + Clone,
    ) -> Result<Self> {
        let first = parents.first().context("missing publication parent")?;
        let point = OutPoint::new(first.compute_txid(), terms.layout.first() as u32);
        let digest = spends
            .clone()
            .flat_map(|tx| &tx.input)
            .find(|i| i.previous_output == point)
            .and_then(piece_digest)
            .context("missing first witness")?;
        let Recovery::Complete(bytes) = recover(digest, parents, spends)? else {
            anyhow::bail!("incomplete witness publication")
        };
        Self::new(terms, bytes)
    }

    /// Read all original bytes and require the exact agreed wave of reveals
    /// for the regtest fee receipt. Independent indexers can also use recover
    /// when someone combines or splits the reward spends.
    pub(crate) fn read(terms: Terms, txs: &[Transaction]) -> Result<Self> {
        ensure!(txs.len() == terms.publications(), "incomplete publication");
        let (parents, reveals) = txs.split_at(terms.funders);
        let digest = marker(&reveals[0])?;
        let Recovery::Complete(bytes) = recover(digest, parents, reveals)? else {
            anyhow::bail!("incomplete witness transcript")
        };
        let plan = Self::new(terms, bytes)?;
        ensure!(
            plan.reveals(parents)? == reveals,
            "unexpected reveal ordering or fees"
        );
        Ok(plan)
    }

    /// Extract publication bytes and check their funding graph. This does not
    /// import blocks into Core or verify private payment proofs.
    pub fn from_recording(round: &StockRound) -> Result<Self> {
        let chain = Chain::confirmed(&round.blocks)?;
        let (_, publication) = chain.publication()?;
        Ok(publication.parts)
    }

    pub fn funders(&self) -> usize {
        self.terms.funders
    }

    fn piece(&self, index: usize) -> Result<Opening> {
        let layout = self.terms.layout;
        let start = index * layout.width();
        let bytes = self
            .bytes
            .get(start..start + layout.width())
            .context("missing piece")?;
        layout.opening(&self.digest, index, bytes)
    }

    /// Construct one unsigned parent. Use a fresh, independently funded
    /// regtest coin. A previous recording's signatures cannot be reused.
    /// The source must fund the full quoted reserve plus the separate costs.
    pub fn parent_outputs(
        &self,
        row: usize,
        source: &Coin,
        reserve: TxOut,
        service: Option<[u8; 32]>,
    ) -> Result<Vec<TxOut>> {
        ensure!(row < self.funders(), "unknown funder");
        destination(&source.output)?;
        destination(&reserve)?;
        let mut destinations = HashSet::from([source.output.script_pubkey.clone()]);
        ensure!(
            service.is_some() == self.terms.layout.publisher().paid(),
            "publisher policy changed"
        );
        ensure!(
            destinations.insert(reserve.script_pubkey.clone()),
            "reused funding destination"
        );
        let mut outputs = vec![reserve];
        if let Some(address) = service {
            let payment = pay(address, SERVICE);
            ensure!(
                destinations.insert(payment.script_pubkey.clone()),
                "reused service destination"
            );
            outputs.push(payment);
        }
        let per_row = self.terms.layout.pieces();
        let amounts = self.terms.layout.rewards()?;
        for i in row * per_row..(row + 1) * per_row {
            let output = TxOut {
                value: amounts[i % per_row],
                script_pubkey: self.piece(i)?.script_pubkey,
            };
            ensure!(
                destinations.insert(output.script_pubkey.clone()),
                "repeated reward"
            );
            outputs.push(output);
        }
        let mut remaining = source.sats();
        for output in &outputs {
            ensure!(
                output.value >= output.script_pubkey.minimal_non_dust(),
                "dust output"
            );
            remaining = remaining
                .checked_sub(output.value.to_sat())
                .context("insufficient funding")?;
        }
        ensure!(remaining == fee(&outputs), "wrong parent fee or reserve");
        Ok(outputs)
    }

    /// Service income and both publication fees, excluding the reserve.
    /// A reserve must separately cover principal and its settlement fee share.
    pub fn cost_per_funder(&self) -> Result<u64> {
        self.terms.layout.cost()
    }

    /// Anyone can claim a reward by publishing its piece. When a third
    /// party has already done so, keep the other inputs of the affected
    /// reveal. Their real remaining rewards pay the fee. No signature,
    /// reserve or payout changes. Core must still accept the new fee rate.
    pub(crate) fn remaining<'a>(
        &self,
        parents: &[Transaction],
        confirmed: impl Iterator<Item = &'a Transaction>,
    ) -> Result<Vec<(Transaction, u64)>> {
        let Recovery::Incomplete { missing } = recover(self.digest, parents, confirmed)? else {
            return Ok(Vec::new());
        };
        let mut missing = missing.into_iter().collect::<HashSet<_>>();
        let mut remaining = Vec::new();
        for (fragment, mut tx) in self.reveals(parents)?.into_iter().enumerate() {
            let parent = &parents[fragment / self.terms.reveals_per_funder()];
            tx.input
                .retain(|input| missing.remove(&input.previous_output));
            if tx.input.is_empty() {
                continue;
            }
            let paid = tx
                .input
                .iter()
                .map(|input| {
                    parent.output[input.previous_output.vout as usize]
                        .value
                        .to_sat()
                })
                .sum();
            remaining.push((tx, paid));
        }
        ensure!(missing.is_empty(), "missing reward scripts");
        Ok(remaining)
    }

    /// Build complete reveals against actual parent txids in funding order.
    /// The parent signature may change its wtxid. Always use the signed txid.
    pub fn reveals(&self, parents: &[Transaction]) -> Result<Vec<Transaction>> {
        let (layout, commitments) = commitments(parents)?;
        ensure!(
            parents.len() == self.funders()
                && layout == self.terms.layout
                && commitments.len() * layout.width() == self.bytes().len(),
            "wrong publication dimensions"
        );
        let mut txs = Vec::new();
        for fragment in 0..self.terms.reveals_per_funder() * self.funders() {
            let range = self.terms.range(fragment)?;
            let group = &commitments[range.clone()];
            let budget = layout.reveal_fee(range.len())?;
            let mut inputs = Vec::with_capacity(range.len());
            for (n, (point, output)) in group.iter().enumerate() {
                let piece = self.piece(range.start + n)?;
                ensure!(
                    piece.script_pubkey == output.script_pubkey,
                    "unexpected reward program"
                );
                inputs.push(input(*point, piece));
            }
            let tx = reveal(&self.digest(), fragment, inputs)?;
            ensure!(budget == RATE * tx.vsize() as u64, "incorrect reveal fee");
            txs.push(tx);
        }
        Ok(txs)
    }
}

/// Public outpoints in transcript order. These quantities never infer
/// a funding entitlement. The caller authenticates the ordered parents.
type Claims<'a> = Vec<(OutPoint, &'a TxOut)>;

fn commitments(parents: &[Transaction]) -> Result<(Layout, Claims<'_>)> {
    let first = parents.first().context("no publication parents")?;
    let layout = Layout::from_parent(first)?;
    layout.validate(parents.len())?;
    let n = layout.pieces();
    let mut result = Vec::new();
    let mut scripts = HashSet::new();
    let mut deposits = HashSet::new();
    for parent in parents {
        ensure!(
            parent.input.len() == 1
                && deposits.insert(parent.input[0].previous_output)
                && parent.output.len() == layout.first() + n
                && Layout::from_parent(parent)? == layout
                && parent.weight().to_wu() <= 400_000,
            "invalid publication parent"
        );
        for output in &parent.output[..layout.first()] {
            destination(output)?;
        }
        let txid = parent.compute_txid();
        for (i, output) in parent.output.iter().enumerate() {
            ensure!(
                output.value >= output.script_pubkey.minimal_non_dust()
                    && scripts.insert(&output.script_pubkey),
                "dust or repeated program"
            );
            if i < layout.first() {
                continue;
            }
            result.push((OutPoint::new(txid, u32::try_from(i)?), output));
        }
    }
    Ok((layout, result))
}

/// Never return a partial transcript for payment processing.
pub enum Recovery {
    Incomplete { missing: Vec<OutPoint> },
    Complete(Vec<u8>),
}

/// Scan actual spends from the selected chain, independently of their
/// grouping, fee inputs, reward recipients, markers or order of arrival.
/// Call again on the new branch after a reorganization.
pub fn recover<'a>(
    digest: [u8; 32],
    parents: &[Transaction],
    spends: impl IntoIterator<Item = &'a Transaction>,
) -> Result<Recovery> {
    let (layout, claims) = commitments(parents)?;
    let width = layout.width();
    let mut pending = claims
        .iter()
        .enumerate()
        .map(|(i, (point, _))| (*point, i))
        .collect::<HashMap<_, _>>();
    let mut seen = HashSet::new();
    let mut bytes = vec![0; claims.len() * width];
    for tx in spends {
        for entry in &tx.input {
            let point = entry.previous_output;
            ensure!(!seen.contains(&point), "repeated reward spend");
            let Some(i) = pending.remove(&point) else {
                continue;
            };
            seen.insert(point);
            layout.extract(
                &digest,
                i,
                entry,
                claims[i].1,
                &mut bytes[i * width..(i + 1) * width],
            )?;
        }
    }
    if !pending.is_empty() {
        let missing = claims
            .into_iter()
            .map(|(point, _)| point)
            .filter(|point| pending.contains_key(point))
            .collect();
        return Ok(Recovery::Incomplete { missing });
    }
    ensure!(
        hash_domain(b"transcript", &[&bytes]) == digest,
        "wrong transcript"
    );
    Ok(Recovery::Complete(bytes))
}
