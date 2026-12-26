//! Public regtest inputs. Only a wallet reads its own payment instructions.
//! Public replay reconstructs the shape from bitcoin transactions alone.
use crate::{
    chain::AGG_WIDTH,
    settlement::{FRAGMENT_BYTES, check_funding, is_distribution},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Block, blockdata::constants::COINBASE_MATURITY};
use glyphteck_delivery::mix::{TRANSACTION_WIDTH, check_batch};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

/// The local runner assigns names to shuffled invoices with matching deposits.
/// The file and names are never part of a public round.
#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Plan {
    pub(crate) wallets: Vec<WalletSpec>,
    pub(crate) refunds: Vec<u64>,
    pub(crate) batches: Vec<Vec<String>>,
    fragments_per_funder: usize,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct WalletSpec {
    pub name: String,
    pub deposit_sats: u64,
}

impl Plan {
    /// Load the public schedule from a local directory. Payment amounts stay in
    /// each sender's instruction file, outside this schedule.
    pub(crate) fn read(directory: impl AsRef<Path>) -> Result<Self> {
        let plan: Self = glyphteck_regtest::round::read(&directory.as_ref().join("round.json"))?;
        plan.prepare()
    }

    fn prepare(mut self) -> Result<Self> {
        self.wallets.sort_unstable_by(|a, b| {
            b.deposit_sats
                .cmp(&a.deposit_sats)
                .then(a.name.cmp(&b.name))
        });
        // Independent orders can be grouped by the pinned verifier. Each
        // remaining order gets its own proof and a fresh anchor.
        let mut proofs = Vec::new();
        for group in self.batches {
            ensure!(!group.is_empty(), "empty payment group");
            let mut seen = HashSet::new();
            ensure!(
                group.iter().all(|s| seen.insert(s)),
                "wallet pays twice in one group"
            );
            let (chunks, rest) = group.as_chunks::<AGG_WIDTH>();
            proofs.extend(chunks.iter().map(|chunk| chunk.to_vec()));
            proofs.extend(rest.iter().map(|name| vec![name.clone()]));
        }
        self.batches = proofs;
        let terms = self.terms()?;
        let largest = self
            .refunds
            .iter()
            .copied()
            .fold(self.wallets[0].deposit_sats, u64::max);
        check_funding(terms, largest)?;
        Ok(self)
    }

    pub(crate) fn terms(&self) -> Result<Terms> {
        let funders = self.wallets.iter().filter(|w| w.deposit_sats > 0).count();
        let terms = Terms::new(
            funders,
            self.refunds.len(),
            self.wallets.len(),
            self.fragments_per_funder,
        )?;
        ensure!(terms.exits >= 2, "payment needs a recipient");
        let mut names = HashSet::new();
        for item in &self.wallets {
            ensure!(
                !item.name.is_empty()
                    && item.name.len() <= 64
                    && item
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                    && !item.name.eq_ignore_ascii_case("round"),
                "invalid wallet name"
            );
            ensure!(
                names.insert(item.name.to_ascii_lowercase()),
                "duplicate wallet name"
            );
        }
        ensure!(self.refunds.iter().all(|&sats| sats > 0), "empty refund");
        ensure!(!self.batches.is_empty(), "empty payment schedule");
        for (step, senders) in self.batches.iter().enumerate() {
            ensure!(
                matches!(senders.len(), 1 | AGG_WIDTH),
                "unsupported proof width"
            );
            let mut active = HashSet::new();
            for name in senders {
                let slot = self.slot(name)?;
                ensure!(
                    step != 0 || self.wallets[slot].deposit_sats > 0,
                    "first sender has no deposit"
                );
                ensure!(active.insert(name), "wallet pays twice in one batch");
            }
        }
        Ok(terms)
    }

    pub(crate) fn slot(&self, name: &str) -> Result<usize> {
        self.wallets
            .iter()
            .position(|w| w.name == name)
            .context("unknown wallet")
    }

    pub(crate) fn instructions(&self, dir: &Path, slot: usize) -> PathBuf {
        dir.join(format!("{}.json", self.wallets[slot].name))
    }
}

#[cfg(test)]
#[path = "../tests/rounds/plan.rs"]
mod tests;

pub(crate) const SUBSIDY: u64 = 5_000_000_000;

/// Public dimensions of a round, checked before computing heights or allocating.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Terms {
    pub funders: usize,
    pub refunds: usize,
    pub exits: usize,
    pub parts: usize,
}

impl Terms {
    pub fn new(funders: usize, refunds: usize, exits: usize, parts: usize) -> Result<Self> {
        ensure!(
            funders > 0 && exits >= funders,
            "invalid funding or withdrawal count"
        );
        let sources = funders
            .checked_add(refunds)
            .context("too many funding coins")?;
        let fragments = funders
            .checked_mul(parts)
            .context("publication size overflow")?;
        ensure!(
            parts > 0 && fragments <= usize::from(u8::MAX) + 1,
            "invalid number of publication fragments"
        );
        // Each group is delivered in a single bounded relay batch.
        for count in [sources, exits, fragments] {
            check_batch(count, TRANSACTION_WIDTH)?;
        }
        Ok(Self {
            funders,
            refunds,
            exits,
            parts,
        })
    }

    /// Infer dimensions only. The reader still validates every block, funding
    /// row, proof, withdrawal, collection and exact transaction fee.
    pub fn from_blocks(blocks: &[Block]) -> Result<Self> {
        let base = blocks
            .iter()
            .position(|block| block.txdata.len() > 1)
            .context("missing deposits")?;
        let sources = base
            .checked_sub(COINBASE_MATURITY as usize)
            .context("missing mature funding")?;
        let (index, tx) = blocks
            .iter()
            .enumerate()
            .rev()
            .find_map(|(i, block)| {
                let tx = block.txdata.get(1)?;
                is_distribution(tx).then_some((i, tx))
            })
            .context("missing joint settlement")?;
        let funders = tx.input.len();
        let exits = tx
            .output
            .len()
            .checked_sub(1)
            .context("missing payout outputs")?;
        let refunds = sources.checked_sub(funders).context("unknown funders")?;
        let fragments = index
            .checked_sub(base + sources + refunds)
            .context("missing publication")?;
        ensure!(
            funders > 0 && fragments.is_multiple_of(funders),
            "partial publication"
        );
        Self::new(funders, refunds, exits, fragments / funders)
    }

    pub fn sources(self) -> usize {
        self.funders + self.refunds
    }
    pub fn fragments(self) -> usize {
        self.parts * self.funders
    }
    pub fn capacity(self) -> usize {
        self.fragments() * FRAGMENT_BYTES
    }
    pub fn base(self) -> u32 {
        COINBASE_MATURITY + self.sources() as u32
    }
    pub fn ready(self) -> u32 {
        self.base() + self.sources() as u32 + self.refunds as u32
    }
    pub fn published(self) -> u32 {
        self.ready() + self.fragments() as u32
    }
    pub fn settled(self) -> u32 {
        self.published() + 1
    }
    pub fn tip(self) -> u32 {
        self.settled() + (self.exits + self.funders) as u32
    }
}
