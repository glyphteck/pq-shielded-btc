//! Coordinate only the exact paths selected by this wallet. Sharing
//! several tickets with a watcher also tells it which paths belong together.
use super::{Exit, OutputState, RegtestNode, Route, Ticket, admit_pending};
use anyhow::{Context, Result, ensure};
use bitcoin::Transaction;
use glyphteck_regtest::Coin;
use std::collections::{BTreeMap, BTreeSet};

/// One unconfirmed root, no matter how many selected paths share it.
/// Descendants do not compete with refunds once this transaction confirms.
pub struct ExitDeadline {
    pub root: Transaction,
    pub fee_sats: u64,
    pub blocks_before_refund: u32,
    pub in_mempool: bool,
    /// Only the selected payouts that depend on this root.
    pub selected_sats: u64,
}

impl ExitDeadline {
    /// Size a single fee increase at a rate above the base rate. None
    /// means this root has no designated anchor. This cannot establish
    /// that the anchor is still available or that a miner will include it.
    pub fn reserve(&self, rate_sat_vb: u64) -> Result<Option<crate::trial::FeeReserve>> {
        crate::trial::FeeReserve::for_root(&self.root, self.fee_sats, rate_sat_vb)
    }
}

/// One snapshot of signed paths. Fees and vbytes include unconfirmed
/// ancestors already in the local mempool. Nothing is signed or repriced.
#[derive(Default)]
pub struct ExitPlan {
    /// Selected payouts in request order, including already spent outputs.
    pub payouts: Vec<(Coin, Option<OutputState>)>,
    /// Urgent roots first, including those already in the mempool.
    pub deadlines: Vec<ExitDeadline>,
    pub unconfirmed_fee_sats: u64,
    pub unconfirmed_vbytes: usize,
    pub in_mempool: usize,
    /// Only missing transactions, with the earliest expiring roots first.
    pub pending: Vec<(Transaction, u64)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Confirmed,
    Mempool,
    Pending,
}

impl ExitPlan {
    pub fn blocks_before_refund(&self) -> Option<u32> {
        self.deadlines.first().map(|d| d.blocks_before_refund)
    }

    /// Each digest must be independently approved. Conflicting packages,
    /// duplicate payouts and inconsistent views require a new selection.
    pub fn inspect(node: &RegtestNode, selected: &[(Ticket, &[u8])]) -> Result<Self> {
        ensure!(!selected.is_empty(), "no payouts selected");
        let tip = node.tip()?;
        let paths = selected
            .iter()
            .map(|(ticket, bytes)| {
                let route = ticket.route(bytes)?;
                let exit = route.observe(node)?;
                Ok((route, exit))
            })
            .collect::<Result<Vec<_>>>()?;
        ensure!(node.tip()? == tip, "exit branch changed");
        Self::combine(&paths)
    }

    fn combine(paths: &[(Route, Exit)]) -> Result<Self> {
        let mut plan = Self::default();
        let mut payouts = BTreeSet::new();
        let mut seen = BTreeMap::new();
        let mut spent = BTreeSet::new();
        let mut pending = BTreeMap::new();
        let mut deadlines = BTreeMap::new();
        for (route, exit) in paths {
            ensure!(payouts.insert(exit.payout.point), "duplicate exit payout");
            plan.payouts.push((exit.payout.clone(), exit.confirmed));
            let confirmed = route.steps.len() - exit.unconfirmed();
            for (depth, step) in route.steps.iter().enumerate() {
                let state = if depth < confirmed {
                    State::Confirmed
                } else if depth < confirmed + exit.in_mempool {
                    State::Mempool
                } else {
                    State::Pending
                };
                let id = step.tx.compute_txid();
                let urgency = if depth == 0 {
                    exit.blocks_before_refund
                } else {
                    None
                };
                if let Some(left) = urgency {
                    let deadline = deadlines.entry((left, id)).or_insert_with(|| ExitDeadline {
                        root: step.tx.clone(),
                        fee_sats: step.fee,
                        blocks_before_refund: left,
                        in_mempool: state == State::Mempool,
                        selected_sats: 0,
                    });
                    deadline.selected_sats = deadline
                        .selected_sats
                        .checked_add(exit.payout.sats())
                        .context("exit total overflow")?;
                }
                let entry = (&step.tx, step.fee, depth, urgency, state);
                if let Some(prior) = seen.insert(id, entry) {
                    // Same txid alone does not identify its witnesses.
                    ensure!(prior == entry, "inconsistent shared exit");
                    continue;
                }
                for input in &step.tx.input {
                    ensure!(spent.insert(input.previous_output), "conflicting exits");
                }
                if state != State::Confirmed {
                    plan.unconfirmed_fee_sats = plan
                        .unconfirmed_fee_sats
                        .checked_add(step.fee)
                        .context("exit fee overflow")?;
                    plan.unconfirmed_vbytes = plan
                        .unconfirmed_vbytes
                        .checked_add(step.tx.vsize())
                        .context("exit size overflow")?;
                    if state == State::Mempool {
                        plan.in_mempool += 1;
                    } else {
                        pending.insert(
                            (depth, urgency.unwrap_or(u32::MAX), id),
                            (step.tx.clone(), step.fee),
                        );
                    }
                }
            }
        }
        ensure!(
            spent.is_disjoint(&payouts),
            "payout is an intermediate output"
        );
        plan.pending = pending.into_values().collect();
        plan.deadlines = deadlines.into_values().collect();
        Ok(plan)
    }

    /// Recheck the whole selection before submitting anything. Admission
    /// is sequential, so re-inspect after a partial relay or a tip change.
    pub fn relay(node: &RegtestNode, selected: &[(Ticket, &[u8])]) -> Result<Self> {
        let plan = Self::inspect(node, selected)?;
        admit_pending(node, plan.pending)?;
        Self::inspect(node, selected)
    }
}

#[cfg(test)]
#[path = "../../../tests/rounds/exit_plan.rs"]
mod tests;
