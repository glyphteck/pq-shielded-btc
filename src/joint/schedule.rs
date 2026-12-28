//! A dry run of each child with its parents does not measure their
//! combined cluster. Reserve room for the payout before scheduling data.
//! A confirmed parent disconnects its remaining reveals from the others.
use super::*;
use crate::{
    index::{Checkpoint, Inclusion, Verified},
    witness::{self, WitnessPlan},
};
use bitcoin::Txid;
use std::collections::BTreeSet;

#[derive(Default)]
pub(crate) struct RelayPlan {
    /// Independently dry-run, in dependency order. Relay one at a time.
    pub now: Vec<Transaction>,
    /// Keep the approved package and refresh after a confirmation.
    pub deferred: Vec<Transaction>,
}

struct Capacity {
    count: usize,
    weight: u64,
}

impl Capacity {
    fn new(limits: Limits, existing: &Connected) -> Result<Self> {
        let weight = limits
            .vbytes
            .checked_mul(4)
            .context("invalid cluster size limit")?;
        ensure!(limits.count > 0 && weight > 0, "invalid cluster limits");
        Ok(Self {
            count: limits.count.saturating_sub(existing.ids.len()),
            weight: weight.saturating_sub(existing.weight),
        })
    }

    fn reserve(&mut self, tx: &Transaction) -> bool {
        // The admission reader requires Core's adjusted vsize to agree
        // with this value. Round each new member up to whole virtual bytes.
        let weight = tx.vsize() as u64 * 4;
        if self.count == 0 || weight > self.weight {
            return false;
        }
        self.count -= 1;
        self.weight -= weight;
        true
    }
}

/// A local observation. Nothing in this report authorizes a spend or
/// guarantees that a missing transaction would be admitted.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct PackageStatus {
    pub tip: Checkpoint,
    pub txid: Txid,
    pub payout: PayoutLocation,
    pub parents: Coverage,
    pub pieces: Coverage,
    /// Filled only after the confirmed reader verifies the entire payment.
    pub completion: Option<Inclusion>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PayoutLocation {
    Unseen,
    InMempool,
    Confirmed(Inclusion),
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Coverage {
    pub confirmed: usize,
    pub in_mempool: usize,
    pub unseen: usize,
}

impl Coverage {
    fn new(total: usize, unconfirmed: usize, unseen: usize) -> Result<Self> {
        ensure!(
            unseen <= unconfirmed && unconfirmed <= total,
            "inconsistent publication coverage"
        );
        Ok(Self {
            confirmed: total - unconfirmed,
            in_mempool: unconfirmed - unseen,
            unseen,
        })
    }
}

struct Snapshot<'a> {
    parents: &'a [Transaction],
    unconfirmed: BTreeSet<Txid>,
    present: Vec<Txid>,
    missing: Vec<(&'a Transaction, u64)>,
    payout: PayoutLocation,
    cost: u64,
    parts: WitnessPlan,
    remaining: Vec<(Transaction, u64)>,
}

/// Read the verified block history and the same set of pending inputs
/// for observation and relay. Neither path uses mempool data for credit.
fn inspect<R>(
    node: &impl Policy,
    view: &Verified,
    publication: &[Transaction],
    settlement: &Transaction,
    read: impl FnOnce(Snapshot<'_>) -> Result<R>,
) -> Result<R> {
    let (parts, cost) = view.check_package(settlement, publication)?;
    let parents = &publication[..parts.funders()];
    let points = publication
        .iter()
        .chain([settlement])
        .flat_map(|tx| tx.input.iter().map(|i| i.previous_output))
        .collect::<Vec<_>>();
    node.with_pending(view.checkpoint(), &points, |in_flight| {
        let mut unconfirmed = BTreeSet::new();
        let mut present = Vec::new();
        let mut missing = Vec::new();
        for parent in parents {
            if view.confirmed(parent)? {
                continue;
            }
            let id = parent.compute_txid();
            unconfirmed.insert(id);
            if in_flight.contains(parent)? {
                present.push(id);
            } else {
                missing.push((parent, fee(&parent.output)));
            }
        }
        let settled = view.confirmed(settlement)?;
        let payout_pending = !settled && in_flight.contains(settlement)?;
        ensure!(
            !settled || unconfirmed.is_empty(),
            "missing confirmed reserve parent"
        );
        ensure!(
            !payout_pending || missing.is_empty(),
            "missing reserve parent"
        );
        let payout = if settled {
            PayoutLocation::Confirmed(view.inclusion(settlement.compute_txid())?)
        } else if payout_pending {
            PayoutLocation::InMempool
        } else {
            PayoutLocation::Unseen
        };
        // Other claimants can spend individual rewards. Match actual
        // outpoints even when a claimant regrouped them or added fees.
        let seen = view.transactions().chain(in_flight.transactions());
        let remaining = parts.remaining(parents, seen)?;
        read(Snapshot {
            parents,
            unconfirmed,
            present,
            missing,
            payout,
            cost,
            parts,
            remaining,
        })
    })
}

/// Inspect even when current fees or cluster limits prevent relay.
pub(crate) fn status(
    node: &impl Policy,
    view: &Verified,
    publication: &[Transaction],
    settlement: &Transaction,
) -> Result<PackageStatus> {
    inspect(node, view, publication, settlement, |state| {
        let txid = settlement.compute_txid();
        let total = publication[state.parents.len()..]
            .iter()
            .map(|tx| tx.input.len())
            .sum();
        let unseen = state.remaining.iter().map(|(tx, _)| tx.input.len()).sum();
        let waiting =
            match witness::recover(state.parts.digest(), state.parents, view.transactions())? {
                witness::Recovery::Complete(_) => 0,
                witness::Recovery::Incomplete { missing } => missing.len(),
            };
        let completion = if waiting == 0 && matches!(state.payout, PayoutLocation::Confirmed(_)) {
            Some(view.payment(txid)?.completion)
        } else {
            None
        };
        Ok(PackageStatus {
            tip: view.checkpoint(),
            txid,
            payout: state.payout,
            parents: Coverage::new(
                state.parents.len(),
                state.unconfirmed.len(),
                state.missing.len(),
            )?,
            pieces: Coverage::new(total, waiting, unseen)?,
            completion,
        })
    })
}

/// Only offer work the current node can accept alongside all earlier
/// members of this relay step.
pub(crate) fn preflight(
    node: &impl Policy,
    view: &Verified,
    publication: &[Transaction],
    settlement: &Transaction,
) -> Result<RelayPlan> {
    inspect(node, view, publication, settlement, |state| {
        let Snapshot {
            unconfirmed,
            present,
            missing,
            payout,
            cost,
            remaining,
            ..
        } = state;
        let mut plan = RelayPlan::default();
        let limits = node.limits()?;
        let connected = node.connected(&present)?;
        let mut capacity = Capacity::new(limits, &connected)?;
        for &(parent, price) in &missing {
            // Parents are independent until joined by the payout. Do not
            // offer any of them unless the combined payout can be checked.
            node.check(&[(parent, price)])?;
            ensure!(
                capacity.reserve(parent),
                "no room to check the complete settlement"
            );
            plan.now.push(parent.clone());
        }
        let needs_payout = matches!(payout, PayoutLocation::Unseen);
        if needs_payout {
            // Structural checks and matching share tags do not establish
            // script validity. A crowded mempool cannot waive this check.
            ensure!(
                capacity.reserve(settlement),
                "no room to check the complete settlement. refresh after confirmation"
            );
            let mut package = missing.clone();
            package.push((settlement, cost));
            node.check(&package)?;
        }

        for (reveal, paid) in remaining {
            let id = reveal.input[0].previous_output.txid;
            ensure!(
                reveal
                    .input
                    .iter()
                    .all(|input| input.previous_output.txid == id),
                "mixed reveal parents"
            );
            if unconfirmed.contains(&id) && !capacity.reserve(&reveal) {
                plan.deferred.push(reveal);
                continue;
            }
            let mut package = missing
                .iter()
                .copied()
                .filter(|(parent, _)| parent.compute_txid() == id)
                .collect::<Vec<_>>();
            package.push((&reveal, paid));
            node.check(&package)?;
            plan.now.push(reveal);
        }
        if needs_payout {
            plan.now.push(settlement.clone());
        }
        ensure!(
            node.connected(&present)? == connected,
            "mempool cluster changed during check"
        );
        Ok(plan)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::OutPoint;

    #[test]
    fn relay_respects_count_weight_and_existing_occupancy() -> Result<()> {
        let tx = spending(OutPoint::null(), vec![]);
        let size = tx.vsize() as u64;
        let limits = Limits {
            count: 2,
            vbytes: size * 2,
        };
        let mut fresh = Capacity::new(limits, &Connected::default())?;
        assert!(fresh.reserve(&tx) && fresh.reserve(&tx));
        assert!(!fresh.reserve(&tx));
        let mut by_count = Capacity::new(Limits { count: 1, ..limits }, &Connected::default())?;
        assert!(by_count.reserve(&tx));
        assert!(!by_count.reserve(&tx));
        let existing = Connected {
            weight: size * 4 + 1,
            ids: BTreeSet::from([tx.compute_txid()]),
        };
        let mut full = Capacity::new(limits, &existing)?;
        assert!(!full.reserve(&tx));
        assert!(
            Capacity::new(
                Limits {
                    count: 2,
                    vbytes: u64::MAX
                },
                &existing
            )
            .is_err()
        );
        Ok(())
    }
}
