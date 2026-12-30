//! Partition one wallet's unspent notes into independent withdrawals.
//! Each existing proof can consume one or two notes. There is no public
//! owner identifier, aggregate owner balance or cross-payout spend.
use super::*;
use crate::settlement::check_collection;
use std::collections::HashSet;

/// Private wallet-local selection. Each element is spent to its own fresh
/// one-use script. Never export this grouping to a coordinator.
pub struct Withdrawals {
    groups: Vec<Vec<InputNote>>,
    amounts: Vec<u64>,
}

impl Inbox {
    /// Use the fewest possible payouts, then minimize the spread in their
    /// amounts within this wallet. At fixed count and sum, minimizing the
    /// sum of squares gives the same ordering as minimizing variance.
    pub fn withdrawals(&self) -> Result<Withdrawals> {
        self.select_withdrawals(|_| Ok(()))
    }

    /// Recovery has the committed payouts, even if the agreed round's
    /// privacy limits are no longer available. Never reselect by variance.
    pub(crate) fn restore_withdrawals(&self, payouts: &[Payout]) -> Result<Withdrawals> {
        self.select_withdrawals(|classes| {
            ensure!(
                classes
                    .iter()
                    .map(|&(sats, _)| sats)
                    .eq(payouts.iter().map(|p| p.sats)),
                "wrong withdrawal amounts"
            );
            Ok(())
        })
    }

    /// Rank only the pairings the agreed round can accommodate. No
    /// spending evidence leaves the wallet while it considers candidates.
    pub(crate) fn select_withdrawals(
        &self,
        accept: impl Fn(&[(u64, bool)]) -> Result<()>,
    ) -> Result<Withdrawals> {
        let values = self.notes.iter().map(|note| note.value).collect::<Vec<_>>();
        let (indices, amounts) = partition(&values, accept)?;
        Ok(Withdrawals {
            groups: indices
                .iter()
                .map(|slots| slots.iter().map(|&i| self.notes[i].clone()).collect())
                .collect(),
            amounts,
        })
    }
}

impl Withdrawals {
    pub(crate) fn classes(&self) -> impl Iterator<Item = (u64, bool)> + '_ {
        self.amounts
            .iter()
            .zip(&self.groups)
            .map(|(&sats, notes)| (sats, notes.len() == 2))
    }

    pub fn amounts(&self) -> &[u64] {
        &self.amounts
    }

    pub fn prove(
        &self,
        wallet: &Wallet,
        ledger: &Ledger,
        slot: usize,
        recipient: [u8; 32],
    ) -> Result<(SpendBody, LocalSpendProof)> {
        let sats = *self.amounts.get(slot).context("unknown payout")?;
        wallet.withdraw_from(
            ledger,
            self.groups[slot].clone(),
            Payout { recipient, sats },
        )
    }
}

// Pair the smallest with the largest. Exchanging any crossed allocation
// toward those extremes does not increase the sum of squares or reduce
// the smaller payout. For odd counts, try each possible unpaired note.
fn partition(
    values: &[u64],
    accept: impl Fn(&[(u64, bool)]) -> Result<()>,
) -> Result<(Vec<Vec<usize>>, Vec<u64>)> {
    let total = values
        .iter()
        .try_fold(0u64, |s, &x| s.checked_add(x))
        .context("balance overflow")?;
    ensure!(
        total <= bitcoin::Amount::MAX_MONEY.to_sat(),
        "balance exceeds supply"
    );
    let mut order = (0..values.len()).collect::<Vec<_>>();
    order.sort_unstable_by_key(|&i| (values[i], i));
    let tries = if order.len() % 2 == 1 { order.len() } else { 1 };
    let mut best = Err(anyhow::anyhow!("notes cannot cover collection fees"));
    let mut lowest = u128::MAX;
    for skip in 0..tries {
        // Equal singles produce the same sorted amounts and input counts.
        // The first note in ledger order breaks ties during recovery.
        if skip > 0 && values[order[skip]] == values[order[skip - 1]] {
            continue;
        }
        let mut indices = vec![];
        let mut rest = order.clone();
        if rest.len() % 2 == 1 {
            indices.push(vec![rest.remove(skip)]);
        }
        for (&small, &large) in rest.iter().zip(rest.iter().rev()).take(rest.len() / 2) {
            indices.push(vec![small, large]);
        }
        let amounts: Vec<u64> = indices
            .iter()
            .map(|pair| pair.iter().map(|&i| values[i]).sum())
            .collect();
        if amounts.iter().any(|&s| check_collection(s).is_err()) {
            continue;
        }
        let score = amounts.iter().map(|&v| u128::from(v).pow(2)).sum::<u128>();
        if score >= lowest {
            continue;
        }
        let classes: Vec<_> = amounts
            .iter()
            .zip(&indices)
            .map(|(&sats, group)| (sats, group.len() == 2))
            .collect();
        match accept(&classes) {
            Ok(()) => {
                best = Ok((indices, amounts));
                lowest = score;
            }
            Err(err) if best.is_err() => best = Err(err),
            Err(_) => {}
        }
    }
    best
}

impl Wallet {
    /// Restore *all* of this wallet's withdrawals in original note order.
    /// The locally saved decision binds every input and attachment.
    pub(crate) fn redeemed(&self, ledger: &Ledger, spends: &[SpendBody]) -> Result<Inbox> {
        let mut markers = HashSet::new();
        let mut total = 0u64;
        for spend in spends {
            total = total
                .checked_add(crate::clearing::claim(spend)?.sats)
                .context("withdrawal overflow")?;
            for nf in spend.markers() {
                ensure!(
                    ledger.is_spent(&nf) && markers.insert(nf),
                    "missing or repeated redemption"
                );
            }
        }
        // Earlier payments can have consumed other receipts. Every owned
        // note must be spent, but only the selected withdrawals belong here.
        let inbox = self.read_notes(ledger, |nf| {
            ensure!(ledger.is_spent(nf), "unexpected balance after settlement");
            Ok(markers.contains(nf))
        })?;
        ensure!(
            inbox.notes.len() == markers.len() && inbox.balance()? == total,
            "withdrawals do not match recovered notes"
        );
        Ok(inbox)
    }

    pub(super) fn withdraw_from(
        &self,
        ledger: &Ledger,
        inputs: Vec<InputNote>,
        payout: Payout,
    ) -> Result<(SpendBody, LocalSpendProof)> {
        let sats = inputs
            .iter()
            .try_fold(0u64, |sum, n| sum.checked_add(n.value))
            .context("withdrawal overflow")?;
        ensure!(
            payout.sats > 0 && sats == payout.sats,
            "payout must equal selected notes"
        );
        self.local_proof(ledger, inputs, Vec::new(), Some(payout), 0)
    }
}

#[cfg(test)]
#[path = "../../tests/rounds/withdrawals.rs"]
mod tests;
