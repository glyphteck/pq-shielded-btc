//! A plan describes synthetic wallet instructions. A public recording
//! contains only blocks. The public receipt still exposes its control ID.
use super::*;
use crate::{chain::owner_fee, funded, participant::collection};
use glyphteck_binding::{MAX_DATA_BYTES, MAX_SEAL_BYTES};
use glyphteck_regtest::round;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub payments: Vec<Send>,
    pub withdrawals: Vec<Request>,
    pub wait_blocks: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Send {
    pub deposit_sats: u64,
    pub payment: Payment,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Payment {
    /// Send a private authorization to one recipient for later settlement.
    Offer(Order),
    /// Confirm a payment to one or two addresses while their owners are away.
    Direct(Vec<Order>),
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub(crate) struct Order<T = usize> {
    pub recipient: T,
    pub sats: u64,
}

/// Chronological requests. A wallet may come back repeatedly or stay away.
#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub recipient: usize,
    pub amount: Exit,
}

/// Only an explicit fixed payout can be paired with an invoice. The plan
/// uses recipient numbers. The holder receives only the resolved invoice.
#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Exit<T = usize> {
    All,
    Sats(u64),
    WithPayment { sats: u64, payment: Order<T> },
}

impl<T> Exit<T> {
    pub(super) fn amounts(
        self,
        received: u64,
        notes: usize,
    ) -> Result<(u64, u64, Option<Order<T>>)> {
        let available = net_payout(received, notes)?;
        let (payout, payment) = match self {
            Self::All => (available, None),
            Self::Sats(sats) => (sats, None),
            Self::WithPayment { sats, payment } => (sats, Some(payment)),
        };
        funded::check_payout(payout)?;
        let change = match &payment {
            Some(order) => {
                glyphteck_delivery::NoteBudget::for_payments(&[((), order.sats)], payout)?
                    .change(available)?
            }
            None => available
                .checked_sub(payout)
                .context("withdrawal exceeds notes")?,
        };
        check_change(change)?;
        Ok((payout, change, payment))
    }
}

fn check_change(change: u64) -> Result<()> {
    // Every positive remainder must still support a later solo withdrawal
    // and personal spend at this profile's fees.
    if change > 0 {
        net_payout(change, 1).context("change cannot fund its own exit")?;
    }
    Ok(())
}

#[derive(Serialize, Default)]
pub struct Credit {
    /// Incoming payments over the entire plan, excluding change to self.
    pub notes: usize,
    pub received_sats: u64,
    /// Live notes and spendable value before future exit costs.
    pub retained_notes: usize,
    pub retained_sats: u64,
}

impl Credit {
    fn receive(&mut self, sats: u64) -> Result<()> {
        self.received_sats = self
            .received_sats
            .checked_add(sats)
            .context("credit total")?;
        self.retained_sats = self.retained_sats.checked_add(sats).context("balance")?;
        self.notes += 1;
        self.retained_notes += 1;
        Ok(())
    }
}

/// A private quote for one visit, including the separate personal spend.
#[derive(Serialize)]
pub struct Debit {
    pub recipient: usize,
    pub available_sats: u64,
    pub payment_sats: u64,
    pub withdrawal_sats: u64,
    pub retained_sats: u64,
    pub collected_sats: u64,
}

#[derive(Serialize, Default)]
pub struct Budget {
    pub recipients: Vec<Credit>,
    pub withdrawals: Vec<Debit>,
    pub deposits_sats: u64,
    pub retained_sats: u64,
    pub sender_receipts: usize,
    pub on_chain_proofs: usize,
    pub miner_sats: u64,
}

pub(super) fn net_payout(received: u64, count: usize) -> Result<u64> {
    let operations = u64::try_from(exit_steps(count)?)?;
    let fees = operations
        .checked_mul(PROOF_FEE)
        .context("withdrawal fees")?;
    let payout = received
        .checked_sub(fees)
        .context("cannot afford withdrawal")?;
    funded::check_payout(payout)?;
    Ok(payout)
}

fn exit_steps(notes: usize) -> Result<usize> {
    Ok(notes.checked_sub(1).context("no live notes")?.max(1))
}

impl Plan {
    pub(super) fn budget(&self) -> Result<Budget> {
        let count = self.payments.len();
        // Each payer needs at least one proof. Bound the input before
        // allocating wallet records or adding any amounts.
        let limit = round::LIMIT as usize;
        ensure!(
            (1..=limit / (2 * MAX_SEAL_BYTES)).contains(&count),
            "invalid payer count"
        );
        ensure!(
            (1..=limit / (2 * MAX_SEAL_BYTES)).contains(&self.withdrawals.len()),
            "invalid withdrawal count"
        );
        let mut costs = Budget {
            on_chain_proofs: count - 1 + count,
            ..Budget::default()
        };
        for (i, payment) in self.payments.iter().enumerate() {
            costs.miner_sats += funded::check_deposit(payment.deposit_sats, i == 0)?;
            costs.deposits_sats += payment.deposit_sats;
            let available = payment
                .deposit_sats
                .checked_sub(PROOF_FEE)
                .context("payment fee")?;
            let targets = match &payment.payment {
                Payment::Offer(order) => {
                    costs.sender_receipts += 1;
                    std::slice::from_ref(order)
                }
                Payment::Direct(orders) => orders.as_slice(),
            };
            ensure!(
                (1..=2).contains(&targets.len()),
                "expected one or two recipients"
            );
            ensure!(
                targets.len() == 1 || targets[0].recipient != targets[1].recipient,
                "duplicate recipient"
            );
            let orders = targets
                .iter()
                .map(|o| (o.recipient, o.sats))
                .collect::<Vec<_>>();
            let change =
                glyphteck_delivery::NoteBudget::for_payments(&orders, 0)?.change(available)?;
            check_change(change)?;
            costs.retained_sats += change;
            for &(recipient, sats) in &orders {
                ensure!(recipient < 2 * count, "invalid recipient number");
                if recipient >= costs.recipients.len() {
                    costs.recipients.resize_with(recipient + 1, Credit::default);
                }
                costs.recipients[recipient].receive(sats)?;
            }
        }
        ensure!(
            costs.deposits_sats <= Amount::MAX_MONEY.to_sat(),
            "excessive credit"
        );
        for credit in &costs.recipients {
            // Even a wallet that stays offline needs an affordable first exit.
            net_payout(credit.received_sats, credit.notes)?;
        }
        for &Request { recipient, amount } in &self.withdrawals {
            let credit = costs
                .recipients
                .get_mut(recipient)
                .context("unknown recipient")?;
            let available_sats = credit.retained_sats;
            let (withdrawal_sats, retained_sats, payment) =
                amount.amounts(available_sats, credit.retained_notes)?;
            costs.on_chain_proofs += exit_steps(credit.retained_notes)?;
            let sweep = collection(OutPoint::null(), [0; 32], withdrawal_sats)?;
            costs.miner_sats += owner_fee(&sweep);
            costs.withdrawals.push(Debit {
                recipient,
                available_sats,
                payment_sats: payment.map_or(0, |order| order.sats),
                withdrawal_sats,
                retained_sats,
                collected_sats: sweep.output[0].value.to_sat(),
            });
            credit.retained_sats = retained_sats;
            credit.retained_notes = usize::from(retained_sats > 0);
            if let Some(order) = payment {
                ensure!(order.recipient != recipient, "self payment");
                // A first-time payee takes the next free invoice number.
                if order.recipient == costs.recipients.len() {
                    costs.recipients.push(Credit::default());
                }
                let payee = costs
                    .recipients
                    .get_mut(order.recipient)
                    .context("unknown payment recipient")?;
                payee.receive(order.sats)?;
                net_payout(payee.retained_sats, payee.retained_notes)?;
            }
        }
        costs.retained_sats += costs
            .recipients
            .iter()
            .map(|c| c.retained_sats)
            .sum::<u64>();
        // Deposit fees include the additional funding signatures.
        costs.miner_sats += u64::try_from(costs.on_chain_proofs - (count - 1))? * PROOF_FEE;

        // Budget the maximum seal and event per update, hex expansion,
        // ownership signatures, backing outputs, block headers, coinbases,
        // the initial maturity interval and one in-flight private handoff.
        let proof_bytes = 2 * (MAX_SEAL_BYTES + MAX_DATA_BYTES + 8192);
        let reserve = 1024 * 1024 + 65536 * (1 + costs.withdrawals.len());
        let required = costs.on_chain_proofs * proof_bytes + reserve;
        ensure!(
            required <= limit && self.wait_blocks as usize <= (limit - required) / 1024,
            "plan exceeds recording limit"
        );
        Ok(costs)
    }
}

pub fn quote(path: &Path) -> Result<Budget> {
    round::read::<Plan>(path)?.budget()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forward() -> Result<Plan> {
        Ok(serde_json::from_str(include_str!(
            "../../tests/rounds/independent-forward.json"
        ))?)
    }

    #[test]
    fn pending_withdrawals_keep_their_plan_and_spend_keys() -> Result<()> {
        use glyphteck_delivery::local::encode;
        use settlement::OwnerAction;

        // Both the plan and the owner's action are inputs to saved results.
        // Pin the public instructions only. No wallet state is needed.
        for (json, bytes) in [
            (
                include_str!("../../tests/rounds/independent-direct.json"),
                "0180b4bf01010200c0b9550180d461030101a0c21e0001a0c21e0101a0c21e18",
            ),
            (
                include_str!("../../tests/rounds/independent-close.json"),
                "0180b4bf01010200c0b9550180d461020000010018",
            ),
        ] {
            let plan: Plan = serde_json::from_str(json)?;
            assert_eq!(hex::encode(encode(&plan)?), bytes);
        }
        let payout = OwnerAction::withdrawal(500_000, None);
        assert_eq!(hex::encode(encode(&payout)?), "02a0c21e");
        Ok(())
    }

    #[test]
    fn onward_invoice_and_fixed_exit_share_one_fee() -> Result<()> {
        let mut plan = forward()?;
        let costs = plan.budget()?;
        assert_eq!((costs.sender_receipts, costs.on_chain_proofs), (0, 5));
        assert_eq!((costs.retained_sats, costs.miner_sats), (0, 706_842));
        let visits: Vec<_> = costs
            .withdrawals
            .iter()
            .map(|d| {
                (
                    d.available_sats,
                    d.payment_sats,
                    d.withdrawal_sats,
                    d.retained_sats,
                )
            })
            .collect();
        assert_eq!(
            visits,
            [
                (1_400_000, 400_000, 500_000, 364_000),
                (400_000, 0, 264_000, 0),
                (1_600_000, 0, 1_464_000, 0),
                (364_000, 0, 228_000, 0),
            ]
        );
        let collected: u64 = costs.withdrawals.iter().map(|d| d.collected_sats).sum();
        let opening = funded::check_deposit(costs.deposits_sats, true)?;
        assert_eq!(collected + costs.miner_sats, costs.deposits_sats + opening);

        // Neither the new payee nor the other holder has to visit.
        plan.withdrawals.truncate(1);
        let away = plan.budget()?;
        assert_eq!((away.on_chain_proofs, away.retained_sats), (2, 2_364_000));
        assert_eq!(away.recipients[2].retained_sats, 400_000);
        // An existing recipient can spend both notes in one update.
        let Exit::WithPayment { payment, .. } = &mut plan.withdrawals[0].amount else {
            panic!("expected an onward invoice")
        };
        payment.recipient = 1;
        let two = plan.budget()?;
        assert_eq!(two.recipients[1].retained_notes, 2);
        let exit = Request {
            recipient: 1,
            amount: Exit::All,
        };
        plan.withdrawals.push(exit);
        assert_eq!(plan.budget()?.withdrawals[1].withdrawal_sats, 1_864_000);
        // A subsequent credit starts a fresh balance after an earlier exit.
        plan.withdrawals.insert(0, exit);
        let again = plan.budget()?;
        assert_eq!(again.recipients[1].received_sats, 2_000_000);
        assert_eq!(again.withdrawals[2].available_sats, 400_000);
        assert_eq!(again.withdrawals[2].withdrawal_sats, 264_000);
        Ok(())
    }

    #[test]
    fn onward_invoice_is_paid_only_after_required_merges() -> Result<()> {
        let mut plan = forward()?;
        plan.payments.extend(forward()?.payments);
        let mut first = plan.withdrawals[0];
        let Exit::WithPayment { payment, .. } = &mut first.amount else {
            panic!("expected an onward invoice")
        };
        payment.recipient = 1;
        plan.withdrawals = vec![
            first,
            Request {
                recipient: 1,
                amount: plan.withdrawals[0].amount,
            },
        ];
        let costs = plan.budget()?;
        // One extra deposit, two initial payments, two withdrawals, one merge.
        assert_eq!(costs.on_chain_proofs, 6);
        assert_eq!(costs.recipients[1].notes, 3);
        assert_eq!(costs.withdrawals[1].retained_sats, 2_428_000);
        assert_eq!(costs.recipients[2].received_sats, 400_000);
        Ok(())
    }

    #[test]
    fn onward_invoice_requires_explicit_affordable_distinct_outputs() -> Result<()> {
        let mut plan = forward()?;
        plan.withdrawals.truncate(1);
        let ambiguous = r#"{"recipient":0,"amount":"all","payment":{"recipient":2,"sats":400000}}"#;
        assert!(serde_json::from_str::<Request>(ambiguous).is_err());
        for sats in [0, 1, u64::MAX] {
            plan.withdrawals[0].amount = Exit::WithPayment {
                sats,
                payment: Order {
                    recipient: 2,
                    sats: 400_000,
                },
            };
            assert!(plan.budget().is_err());
        }
        for (recipient, sats) in [
            (0, 400_000), // self
            (3, 400_000), // skipped invoice
            (usize::MAX, 400_000),
            (2, 0),
            (2, PROOF_FEE), // payee cannot exit
            (2, 763_999),   // change cannot exit
            (2, 764_000),   // no change
            (2, 764_001),
            (2, u64::MAX),
        ] {
            plan.withdrawals[0].amount = Exit::WithPayment {
                sats: 500_000,
                payment: Order { recipient, sats },
            };
            assert!(plan.budget().is_err(), "invoice {recipient}, {sats} sats");
        }
        Ok(())
    }

    #[test]
    fn independent_budgets_include_all_exits_and_private_proofs() -> Result<()> {
        let plan: Plan = serde_json::from_str(include_str!("../../tests/rounds/independent.json"))?;
        let costs = plan.budget()?;
        assert_eq!((costs.sender_receipts, costs.on_chain_proofs), (2, 4));
        assert_eq!(costs.retained_sats, 3_728_000);
        assert_eq!(costs.withdrawals[0].withdrawal_sats, 1_864_000);
        let mut direct: Plan =
            serde_json::from_str(include_str!("../../tests/rounds/independent-direct.json"))?;
        // Check the original two partial exits separately from the return visit.
        direct.withdrawals = vec![
            Request {
                recipient: 0,
                amount: Exit::Sats(1_000_000),
            },
            Request {
                recipient: 1,
                amount: Exit::Sats(1_000_000),
            },
        ];
        let costs = direct.budget()?;
        assert_eq!((costs.sender_receipts, costs.on_chain_proofs), (0, 3));
        assert_eq!((costs.recipients.len(), costs.retained_sats), (2, 728_000));
        assert_eq!(
            costs.withdrawals[0].withdrawal_sats,
            costs.withdrawals[1].withdrawal_sats
        );
        assert_eq!(
            (
                costs.recipients[0].retained_sats,
                costs.recipients[1].retained_sats
            ),
            (264_000, 464_000)
        );
        assert!(Exit::<usize>::Sats(1_264_001).amounts(1_400_000, 1).is_err());
        assert!(Exit::<usize>::Sats(1_263_999).amounts(1_400_000, 1).is_err());
        let close: Plan =
            serde_json::from_str(include_str!("../../tests/rounds/independent-close.json"))?;
        assert_eq!(close.budget()?.retained_sats, 0);
        direct.wait_blocks = u32::MAX;
        assert!(direct.budget().is_err());
        direct.wait_blocks = 0;
        let Payment::Direct(orders) = &mut direct.payments[0].payment else {
            panic!("direct plan")
        };
        orders[1].recipient = orders[0].recipient;
        assert!(direct.budget().is_err());
        let Payment::Direct(orders) = &mut direct.payments[0].payment else {
            unreachable!()
        };
        orders[1].recipient = 1;
        orders[1].sats -= 1;
        assert!(direct.budget().is_err());
        Ok(())
    }

    #[test]
    fn a_returning_holder_can_spend_only_the_change_left_by_earlier_visits() -> Result<()> {
        let mut plan: Plan =
            serde_json::from_str(include_str!("../../tests/rounds/independent-direct.json"))?;
        let costs = plan.budget()?;
        assert_eq!((costs.sender_receipts, costs.on_chain_proofs), (0, 4));
        let path: Vec<_> = costs
            .withdrawals
            .iter()
            .map(|d| {
                (
                    d.recipient,
                    d.available_sats,
                    d.withdrawal_sats,
                    d.retained_sats,
                )
            })
            .collect();
        assert_eq!(
            path,
            [
                (1, 1_600_000, 500_000, 964_000),
                (0, 1_400_000, 500_000, 764_000),
                (1, 964_000, 500_000, 328_000),
            ]
        );
        assert_eq!(costs.retained_sats, 1_092_000);
        plan.withdrawals[2].amount = Exit::Sats(828_001);
        assert!(plan.budget().is_err());
        plan.withdrawals[2].amount = Exit::All;
        assert_eq!(plan.budget()?.retained_sats, 764_000);
        plan.withdrawals.push(plan.withdrawals[2]);
        assert!(plan.budget().is_err());
        plan.withdrawals.truncate(1);
        let away = plan.budget()?;
        assert_eq!(away.recipients[0].retained_sats, 1_400_000);
        assert_eq!(away.on_chain_proofs, 2);
        plan.withdrawals[0].recipient = 2;
        assert!(plan.budget().is_err());
        Ok(())
    }
}
