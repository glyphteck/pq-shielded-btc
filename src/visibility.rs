//! Counts of visibly matching events in a stock payment round.
//!
//! These are event counts, not people or probabilities. Matching events may
//! belong to the same wallet. No claim about timing, network or external
//! information follows from passing a minimum.
use crate::{
    PaymentWindow,
    clearing::{Transcript, claim},
    ledger::{DepositKind, Ledger, Origin, Payout, SpendBody},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The smallest class the wallet agrees to publish at each stage.
/// This local policy does not change Bitcoin or the proof verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinimumGroupSizes {
    pub deposits: usize,
    pub transfers: usize,
    pub withdrawals: usize,
}

/// Sorted class sizes. Every public event appears in exactly one class
/// per stage. No wallet labels or ownership guesses are used.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicGroups {
    /// Active deposits by principal and recovery method, excluding refunds.
    pub deposits: Vec<usize>,
    /// One entry per payment window, grouped by number of consumed notes.
    pub transfers: Vec<Vec<usize>>,
    /// Public claims by bitcoin amount and number of consumed notes.
    pub withdrawals: Vec<usize>,
}

fn sizes<T: Ord>(events: impl IntoIterator<Item = T>) -> Vec<usize> {
    let mut classes = BTreeMap::new();
    for key in events {
        *classes.entry(key).or_insert(0) += 1;
    }
    let mut counts: Vec<_> = classes.into_values().collect();
    counts.sort_unstable();
    counts
}

fn deposits(ledger: &Ledger) -> Vec<usize> {
    sizes(ledger.notes().iter().filter_map(|note| match &note.origin {
        Origin::Deposit(body) => Some((body.sats, body.memo.kind() == DepositKind::Derived)),
        _ => None,
    }))
}

/// Number of one- and two-input payments, in that order. These are
/// already visible in the shuffled proof contributions.
pub(crate) fn input_counts<'a>(spends: impl Iterator<Item = &'a SpendBody>) -> [usize; 2] {
    let mut counts = [0; 2];
    for spend in spends {
        counts[usize::from(spend.second_nullifier.is_some())] += 1;
    }
    counts
}

fn transfers(window: &PaymentWindow) -> Vec<usize> {
    let mut counts = input_counts(window.spends());
    counts.sort_unstable();
    counts.into_iter().filter(|&n| n != 0).collect()
}

fn withdrawal(spend: &SpendBody) -> Result<(u64, bool)> {
    Ok((claim(spend)?.sats, spend.second_nullifier.is_some()))
}

pub(crate) fn withdrawal_classes<'a>(
    spends: impl IntoIterator<Item = &'a SpendBody>,
) -> Result<Vec<(u64, bool)>> {
    spends.into_iter().map(withdrawal).collect()
}

/// The public census includes every payout. For a private decision the
/// wallet can also subtract *all* its own claims in each observed class.
/// A matching claim could still belong to another wallet of the same user.
pub(crate) fn require_other_withdrawals(
    all: &[&SpendBody],
    own: &[Payout],
    minimum: usize,
) -> Result<()> {
    let mut others = BTreeMap::new();
    let mut ours = BTreeMap::new();
    let mut destinations = BTreeSet::new();
    for spend in all {
        let payout = claim(spend)?;
        ensure!(
            destinations.insert(payout.recipient),
            "repeated withdrawal destination"
        );
        let counts = if own.contains(&payout) {
            &mut ours
        } else {
            &mut others
        };
        *counts.entry(withdrawal(spend)?).or_insert(0usize) += 1;
    }
    ensure!(
        ours.values().sum::<usize>() == own.len(),
        "missing wallet withdrawal"
    );
    ensure!(
        ours.keys()
            .all(|class| others.get(class).copied().unwrap_or_default() >= minimum),
        "too few matching withdrawals outside this wallet"
    );
    Ok(())
}

impl PublicGroups {
    pub(crate) fn measure(ledger: &Ledger, transcript: &Transcript) -> Result<Self> {
        let claims = withdrawal_classes(transcript.withdrawals()?)?;
        Ok(Self {
            deposits: deposits(ledger),
            transfers: transcript.windows.iter().map(transfers).collect(),
            withdrawals: sizes(claims),
        })
    }

    /// Require every observed class to clear the matching local minimum.
    pub fn check(&self, minimum: MinimumGroupSizes) -> Result<()> {
        minimum.check_deposits(&self.deposits)?;
        ensure!(!self.transfers.is_empty(), "missing payment windows");
        for window in &self.transfers {
            minimum.check_transfers(window)?;
        }
        minimum.check_withdrawals(&self.withdrawals)
    }
}

fn meets(counts: &[usize], floor: usize) -> bool {
    floor > 0 && !counts.is_empty() && counts.iter().all(|&count| count >= floor)
}

/// Public constraints on which input counts can lead to the agreed
/// withdrawals. The selected notes and which wallet sends stay local.
pub(crate) struct Schedule(Vec<Window>);

struct Window {
    width: usize,
    singles: Vec<usize>,
    after: Vec<bool>,
}

impl Window {
    // Every spend creates two notes. Only a one-input spend increases
    // the live count. Other inputs must already exist before this window.
    fn shapes(&self, live: usize) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.singles.iter().copied().filter_map(move |one| {
            let after = live.checked_add(one)?;
            (after >= 2 * self.width && *self.after.get(after)?).then_some((one, self.width - one))
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Inputs {
    One,
    Two,
    Either,
}

impl Schedule {
    /// Individual wallets may each have a choice that fits, but the
    /// combination can make the agreed closing groups impossible.
    pub(crate) fn advance(
        &self,
        step: usize,
        live: usize,
        [one, two]: [usize; 2],
    ) -> Result<usize> {
        let window = self.0.get(step).context("unknown payment window")?;
        ensure!(
            window.shapes(live).any(|counts| counts == (one, two)),
            "payment inputs cannot lead to the agreed withdrawal groups"
        );
        Ok(live + one)
    }

    /// A wallet knows how many of the live notes nobody else can spend.
    /// A cover sender cannot lend even one of its notes to the window.
    pub(crate) fn inputs(
        &self,
        step: usize,
        live: usize,
        own: usize,
        active: bool,
    ) -> Result<Option<Inputs>> {
        let window = self.0.get(step).context("unknown payment window")?;
        let others = live.checked_sub(own).context("invalid note count")?;
        let fits = |count: usize| {
            window.shapes(live).any(|(one, two)| {
                let present = match count {
                    0 => true,
                    1 => one != 0,
                    _ => two != 0,
                };
                present && one + 2 * two <= others + count
            })
        };
        if !active {
            ensure!(fits(0), "insufficient notes outside this wallet");
            return Ok(None);
        }
        Ok(Some(match (own >= 1 && fits(1), own >= 2 && fits(2)) {
            (true, true) => Inputs::Either,
            (true, false) => Inputs::One,
            (false, true) => Inputs::Two,
            (false, false) => anyhow::bail!("no compatible payment inputs"),
        }))
    }
}

impl MinimumGroupSizes {
    fn check_deposits(self, counts: &[usize]) -> Result<()> {
        ensure!(
            meets(counts, self.deposits),
            "deposit group below wallet minimum"
        );
        Ok(())
    }

    fn check_transfers(self, counts: &[usize]) -> Result<()> {
        ensure!(
            meets(counts, self.transfers),
            "transfer group below wallet minimum"
        );
        Ok(())
    }

    fn check_withdrawals(self, counts: &[usize]) -> Result<()> {
        ensure!(
            meets(counts, self.withdrawals),
            "withdrawal group below wallet minimum"
        );
        Ok(())
    }

    // The common divisor of all possible class sizes must divide their value.
    // Fewer than two minimum groups force one denomination. At exactly
    // two minimum groups, each denomination occurs a multiple of the
    // minimum times. Beyond that, consecutive group sizes are possible.
    // This is a necessary condition only, independent of private notes.
    fn permits_total(self, counts: [usize; 2], sats: u64) -> bool {
        let [mut a, mut b] = counts.map(|n| {
            let floor = self.withdrawals;
            if floor > n / 2 {
                n
            } else if n - floor == floor {
                floor
            } else {
                1
            }
        });
        // The two input counts contribute separate multiples.
        while b != 0 {
            (a, b) = (b, a % b);
        }
        if a == 0 {
            sats == 0
        } else {
            sats.is_multiple_of(a as u64)
        }
    }

    // The wallet pairs its notes, leaving at most one single-input
    // withdrawal per wallet. The public nullifier count reveals the shape.
    fn closing_counts(self, live: usize, wallets: usize, exits: usize) -> Option<[usize; 2]> {
        let pairs = live.checked_sub(exits)?;
        let singles = exits.checked_sub(pairs)?;
        let counts = [singles, pairs];
        (singles <= wallets && counts.iter().all(|&n| n == 0 || n >= self.withdrawals))
            .then_some(counts)
    }

    // Reject impossible public schedules before any deposit. Keeping just
    // a range of live notes loses holes imposed by the matching minimums.
    // No private order, participant identity or note opening enters here.
    pub(crate) fn plan(
        self,
        principals: impl Iterator<Item = u64>,
        widths: &[usize],
        exits: usize,
    ) -> Result<Schedule> {
        let amounts = principals.collect::<Vec<_>>();
        let deposits = sizes(amounts.iter().copied().filter(|&sats| sats > 0));
        self.check_deposits(&deposits)?;
        self.check_transfers(widths)?;
        self.check_withdrawals(&[exits])?;
        let total = amounts
            .iter()
            .try_fold(0u64, |v, &n| v.checked_add(n))
            .context("principal overflow")?;
        // Work backwards once. Keep gaps between possible counts, and
        // reuse the same table when each wallet actually selects inputs.
        let mut after: Vec<_> = (0..=2 * exits)
            .map(|live| {
                self.closing_counts(live, amounts.len(), exits)
                    .is_some_and(|counts| self.permits_total(counts, total))
            })
            .collect();
        let mut windows = Vec::with_capacity(widths.len());
        for (step, &width) in widths.iter().enumerate().rev() {
            let singles = (0..=width)
                .filter(|&n| step != 0 || n == width)
                .filter(|&n| {
                    [n, width - n]
                        .iter()
                        .all(|&k| k == 0 || k >= self.transfers)
                })
                .collect();
            let window = Window {
                width,
                singles,
                after,
            };
            after = (0..=2 * exits)
                .map(|live| window.shapes(live).next().is_some())
                .collect();
            windows.push(window);
        }
        ensure!(
            after.get(deposits.iter().sum::<usize>()) == Some(&true),
            "no possible payment and withdrawal groups"
        );
        windows.reverse();
        Ok(Schedule(windows))
    }

    /// Reserve enough matching payouts for every known claim. A wallet
    /// supplies its claims and a minimum for other wallets before proving.
    /// With all shuffled claims and zero additional slots required, the
    /// same calculation checks the exact public groups and total.
    pub(crate) fn closing(
        self,
        live: usize,
        wallets: usize,
        exits: usize,
        principal: u64,
        known: impl Iterator<Item = (u64, bool)>,
        minimum_others: usize,
    ) -> Result<()> {
        let counts = self
            .closing_counts(live, wallets, exits)
            .context("impossible withdrawal groups")?;
        let mut slots = counts;
        let mut remaining = principal;
        let mut classes = BTreeMap::new();
        for class in known {
            *classes.entry(class).or_insert(0usize) += 1;
        }
        for ((sats, paired), count) in classes {
            crate::settlement::check_collection(sats)?;
            let i = usize::from(paired);
            let required = count
                .checked_add(minimum_others)
                .context("withdrawal count overflow")?
                .max(self.withdrawals);
            // If a second class cannot fit, this amount must fill the
            // entire width. Capacity here includes all classes of this width.
            ensure!(required <= counts[i], "too few matching payout slots");
            let needed = if counts[i] - required < self.withdrawals {
                counts[i]
            } else {
                required
            };
            slots[i] = slots[i]
                .checked_sub(needed)
                .context("too few matching payout slots")?;
            let cost = sats
                .checked_mul(u64::try_from(needed)?)
                .context("payout overflow")?;
            remaining = remaining
                .checked_sub(cost)
                .context("insufficient principal for matching payouts")?;
        }
        // A fully assigned width can no longer absorb any remainder.
        // A partial reservation above removes whole multiples of its
        // divisor, so the original width still bounds the residual total.
        let open = std::array::from_fn(|i| if slots[i] == 0 { 0 } else { counts[i] });
        ensure!(
            self.permits_total(open, remaining),
            "principal cannot be allocated to matching payouts"
        );
        let left = slots.iter().sum::<usize>();
        if left > 0 {
            crate::settlement::check_collection(remaining / u64::try_from(left)?)?;
        }
        Ok(())
    }

    pub(crate) fn opening(self, ledger: &Ledger) -> Result<()> {
        self.check_deposits(&deposits(ledger))
    }

    pub(crate) fn window(self, window: &PaymentWindow) -> Result<()> {
        self.check_transfers(&transfers(window))
    }
}

#[cfg(test)]
#[path = "../tests/rounds/visibility.rs"]
mod tests;
