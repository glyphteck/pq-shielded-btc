//! Public regtest inputs. Only a wallet reads its own payment instructions.
//! Public replay reconstructs the shape from bitcoin transactions alone.
use crate::{
    ledger::MAX_BATCH_SPENDS,
    settlement::{check_funding, is_distribution},
    witness::{Carrier, Layout, Publisher},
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
    /// Number of real spends per window. Recipient counts stay local.
    pub(crate) windows: Vec<usize>,
    pub(crate) minimum_groups: crate::visibility::MinimumGroupSizes,
    pub(crate) delivery: crate::memo::NoteSize,
    pub(crate) deposit: crate::ledger::DepositKind,
    pub(crate) proof: crate::agg::Root,
    pub(crate) carrier: Carrier,
    pub(crate) padding: crate::witness::Padding,
    pub(crate) publisher: Publisher,
    /// Public payout count for the signed fee quote. No owner list.
    withdrawals: usize,
    /// Shared byte budget rounded equally across all funding rows.
    publication_bytes: usize,
}

#[derive(Deserialize, Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct WalletSpec {
    pub name: String,
    pub deposit_sats: u64,
}

impl Plan {
    /// The coordinator only needs enrollment, funding and proof dimensions.
    pub(crate) fn read(directory: impl AsRef<Path>) -> Result<Self> {
        let plan: Self = glyphteck_regtest::round::read(&directory.as_ref().join("round.json"))?;
        plan.prepare()
    }

    pub(crate) fn prepare(mut self) -> Result<Self> {
        self.wallets.sort_unstable_by(|a, b| {
            b.deposit_sats
                .cmp(&a.deposit_sats)
                .then(a.name.cmp(&b.name))
        });
        let terms = self.terms()?;
        let largest = self
            .refunds
            .iter()
            .copied()
            .fold(self.wallets[0].deposit_sats, u64::max);
        check_funding(terms, largest, self.deposit)?;
        Ok(self)
    }

    pub(crate) fn terms(&self) -> Result<Terms> {
        Ok(self.schedule()?.0)
    }

    pub(crate) fn schedule(&self) -> Result<(Terms, crate::visibility::Schedule)> {
        let funders = self.wallets.iter().filter(|w| w.deposit_sats > 0).count();
        ensure!(funders > 0, "missing funding");
        let terms = Terms::new(
            funders,
            self.refunds.len(),
            self.withdrawals,
            self.padding.row(
                self.carrier,
                self.publication_bytes.div_ceil(funders),
                self.publisher,
            )?,
        )?;
        ensure!(self.wallets.len() >= 2, "missing participants");
        check_batch(self.wallets.len(), TRANSACTION_WIDTH)?;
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
        ensure!(!self.windows.is_empty(), "empty payment schedule");
        // Each transfer publishes two encrypted memos even
        // before including proofs. Bound work before opening any relays.
        let mut remaining = terms.capacity() / (2 * self.delivery.bytes());
        for (step, &width) in self.windows.iter().enumerate() {
            ensure!(
                (1..=MAX_BATCH_SPENDS).contains(&width),
                "unsupported proof width"
            );
            let eligible = if step == 0 {
                funders
            } else {
                self.wallets.len()
            };
            ensure!(width <= eligible, "not enough eligible wallets");
            remaining = remaining
                .checked_sub(width)
                .context("payments exceed publication budget")?;
        }
        let schedule = self.minimum_groups.plan(
            self.wallets.iter().map(|wallet| wallet.deposit_sats),
            &self.windows,
            terms.exits,
        )?;
        Ok((terms, schedule))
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Terms {
    pub funders: usize,
    pub refunds: usize,
    pub exits: usize,
    pub layout: Layout,
}

impl Terms {
    pub fn new(funders: usize, refunds: usize, exits: usize, layout: Layout) -> Result<Self> {
        // The first payment splits one deposit into two notes. Later
        // transfers cannot lower that count. Each payout covers at most two.
        ensure!(
            funders > 0 && exits > funders / 2,
            "invalid funding or withdrawal count"
        );
        let sources = funders
            .checked_add(refunds)
            .context("too many funding coins")?;
        layout.validate(funders)?;
        let fragments = funders
            .checked_mul(layout.pieces().div_ceil(layout.group()))
            .context("publication size overflow")?;
        ensure!(
            fragments <= usize::from(u8::MAX) + 1,
            "invalid number of publication fragments"
        );
        layout.cost()?;
        // Each group is delivered in a single bounded relay batch.
        for count in [sources, exits, funders + fragments] {
            check_batch(count, TRANSACTION_WIDTH)?;
        }
        Ok(Self {
            funders,
            refunds,
            exits,
            layout,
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
        let start = base + sources + refunds;
        let parent = blocks
            .get(start)
            .and_then(|b| b.txdata.get(1))
            .context("missing publication parent")?;
        let terms = Self::new(funders, refunds, exits, Layout::from_parent(parent)?)?;
        ensure!(start + terms.publications() == index, "partial publication");
        Ok(terms)
    }

    pub fn sources(self) -> usize {
        self.funders + self.refunds
    }
    pub fn reveals_per_funder(self) -> usize {
        self.layout.pieces().div_ceil(self.layout.group())
    }
    pub fn publications(self) -> usize {
        self.funders * (1 + self.reveals_per_funder())
    }
    pub fn range(self, fragment: usize) -> Result<std::ops::Range<usize>> {
        let row = fragment / self.reveals_per_funder();
        ensure!(row < self.funders, "unexpected reveal");
        let pieces = self.layout.pieces();
        let group = self.layout.group();
        let start = row * pieces + (fragment % self.reveals_per_funder()) * group;
        Ok(start..(start + group).min((row + 1) * pieces))
    }
    pub fn reveal_at(self, height: u32) -> Option<usize> {
        let first = self.ready() + self.funders as u32 + 1;
        (first..=self.published())
            .contains(&height)
            .then(|| (height - first) as usize)
    }
    pub fn publication_fee(self, height: u32, tx: &bitcoin::Transaction) -> Result<u64> {
        ensure!(
            height > self.ready() && height <= self.published(),
            "outside publication window"
        );
        if let Some(fragment) = self.reveal_at(height) {
            self.layout.reveal_fee(self.range(fragment)?.len())
        } else {
            Ok(crate::pqsb::fee(&tx.output))
        }
    }
    pub fn capacity(self) -> usize {
        self.funders * self.layout.row_bytes()
    }
    pub fn base(self) -> u32 {
        COINBASE_MATURITY + self.sources() as u32
    }

    /// One shared frame count for the agreed wallet protocol. Every
    /// transfer delivers at most one note to a given invoice, including
    /// change. If the whole funding roster pays in the opening window, no
    /// wallet can still have its initial note. All inputs here are public.
    pub(crate) fn withdrawal_slots(
        self,
        live: usize,
        mut widths: impl Iterator<Item = usize>,
    ) -> Result<usize> {
        ensure!(
            (self.exits..=2 * self.exits).contains(&live),
            "wrong withdrawal capacity"
        );
        let first = widths.next().context("missing opening window")?;
        ensure!((1..=self.funders).contains(&first), "invalid opening width");
        let initial = first + usize::from(first < self.funders);
        let max_notes = widths
            .try_fold(initial, |n, width| n.checked_add(width))
            .context("payment count overflow")?;

        // Each wallet pairs its notes, keeping at most one single. The
        // public counts also tell us if there can be any singles at all.
        let pairs = live - self.exits;
        let single = usize::from(pairs < self.exits);
        let by_notes = max_notes
            .checked_add(single)
            .context("note count overflow")?
            / 2;
        let slots = (pairs + single).min(by_notes);
        ensure!(slots != 0, "no wallet can hold the required notes");
        Ok(slots)
    }

    pub fn ready(self) -> u32 {
        self.base() + self.sources() as u32 + self.refunds as u32
    }
    pub fn published(self) -> u32 {
        self.ready() + self.publications() as u32
    }
    pub fn settled(self) -> u32 {
        self.published() + 1
    }
    pub fn service_outputs(self) -> usize {
        self.funders * usize::from(self.layout.publisher().paid())
    }
    /// One spend per block through settlement. Independent collections
    /// after that can share a block and have no prescribed order.
    pub fn scheduled_spends(self) -> usize {
        (self.settled() - self.base()) as usize
    }

    pub fn collections(self) -> usize {
        self.exits + self.service_outputs()
    }

    pub fn max_height(self) -> u32 {
        self.settled() + self.collections() as u32
    }
}
