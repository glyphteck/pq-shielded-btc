use super::{Plan, SUBSIDY, WalletSpec};
use crate::witness::{COUNT, PIECE};
use anyhow::Result;

fn forward() -> Result<Plan> {
    Ok(serde_json::from_str(include_str!("forward/round.json"))?)
}

#[test]
fn derived_deposits_reduce_only_the_initial_transaction_cost() -> Result<()> {
    use crate::{ledger::DepositKind, settlement::check_funding};
    let terms = forward()?.terms()?;
    let quote = |kind| check_funding(terms, 200_000, kind);
    assert_eq!(quote(DepositKind::Derived)?, 2_418);
    assert_eq!(
        quote(DepositKind::Encrypted)? - quote(DepositKind::Derived)?,
        2 * (1_136 + 1 + 2)
    );
    Ok(())
}

#[test]
fn quoted_costs_include_only_the_two_actual_payouts() -> Result<()> {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rounds/paired");
    let plan = Plan::read(&directory)?;
    let quote = crate::quote(&directory)?;
    assert_eq!(plan.wallets.len(), 3);
    assert_eq!(plan.terms()?.exits, 2);
    assert_eq!(quote.transcript_bytes, 490_000);
    assert_eq!(quote.deposit_miner_sats, 4_696);
    assert_eq!(quote.publication_miner_sats, 276_110);
    assert_eq!(quote.joint_miner_sats, 2_336);
    assert_eq!(quote.refund_and_collection_miner_sats, 6_462);
    assert_eq!(quote.total_miner_sats, 289_604);
    assert_eq!(quote.publisher_sats, 5_000);
    assert_eq!(quote.publisher_net_sats, 2_846);
    assert_eq!(quote.participant_cost_sats, 292_450);
    Ok(())
}

#[test]
fn all_profiles_price_the_same_eight_payments_without_counting_sweeps_twice() -> Result<()> {
    use crate::{
        Price,
        ledger::DepositKind,
        witness::{Carrier, Publisher},
    };
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rounds/eight");
    let choices = crate::alternatives(&directory)?;
    assert_eq!(choices.len(), 16);
    assert_eq!(choices.iter().filter(|r| r.selected).count(), 1);
    for row in choices {
        let Price::Available(q) = row.result else {
            anyhow::bail!("valid quote missing");
        };
        let service = if row.publisher == Publisher::Service {
            8
        } else {
            0
        };
        assert_eq!(q.publisher_net_sats, service * (5_000 - 2_154));
        assert_eq!(
            q.total_miner_sats + q.publisher_net_sats,
            q.participant_cost_sats
        );
        if row.carrier == Carrier::Taproot {
            let deposit = if row.deposit == DepositKind::Derived {
                2_418
            } else {
                4_696
            };
            let expected = deposit * 8 + 135_200 + 17_184 + 17_232 + service * (5_000 + 86);
            assert_eq!(q.participant_cost_sats, expected);
        }
        if row.selected {
            assert_eq!(
                q.participant_cost_sats,
                crate::quote(&directory)?.participant_cost_sats
            );
        }
    }
    Ok(())
}

#[test]
fn a_funder_can_pay_two_existing_funders_and_leave_no_change() -> Result<()> {
    let mut plan = forward()?;
    // One note each, then two recipients hold two notes apiece.
    for wallet in &mut plan.wallets {
        wallet.deposit_sats = 1_000_000;
    }
    plan.windows = vec![1];
    plan.withdrawals = 2;
    let ready = plan.prepare()?;
    let terms = ready.terms()?;
    assert_eq!((terms.funders, terms.exits), (3, 2));
    let mut too_few = ready;
    too_few.withdrawals = 1;
    assert!(too_few.terms().is_err());
    Ok(())
}

#[test]
fn round_up_once_per_row_and_reject_missing_capacity() -> Result<()> {
    let mut plan =
        Plan::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rounds/batch"))?;
    for bytes in [0, 1, usize::MAX] {
        plan.publication_bytes = bytes;
        assert!(plan.terms().is_err());
    }
    let stripe = 3 * PIECE;
    for extra in [0, 1, stripe - 1, stripe] {
        plan.publication_bytes = stripe * COUNT + extra;
        let terms = plan.terms()?;
        assert_eq!(terms.capacity(), stripe * (COUNT + usize::from(extra > 0)));
        assert_eq!(terms.reveals_per_funder(), 1 + usize::from(extra > 0));
    }
    Ok(())
}

#[test]
fn public_windows_commit_to_widths_without_naming_senders() -> Result<()> {
    let mut plan = forward()?;
    plan.wallets = (1..=6)
        .map(|i| WalletSpec {
            name: format!("owner_{i}"),
            deposit_sats: 1_000_000 + i,
        })
        .collect();
    plan.publication_bytes = 800_000;
    plan.withdrawals = 6;
    plan.windows = vec![4, 1, 1];
    let ready = plan.prepare()?;
    let json = serde_json::to_value(&ready)?;
    assert_eq!(json["windows"], serde_json::json!([4, 1, 1]));
    assert!(json.get("batches").is_none());
    for wallet in ready.wallets {
        assert_eq!(json.to_string().matches(wallet.name.as_str()).count(), 1);
    }
    Ok(())
}

#[test]
fn invalid_schedules_fail_before_signing() -> Result<()> {
    let mut plan = forward()?;
    plan.wallets[1].name = "Alice".into();
    assert!(plan.prepare().is_err());
    let mut plan = forward()?;
    plan.wallets[2].name = "../outside".into();
    assert!(plan.prepare().is_err());
    for windows in [vec![], vec![0], vec![2], vec![4], vec![1, 4], vec![1; 100]] {
        let mut plan = forward()?;
        plan.windows = windows;
        assert!(plan.prepare().is_err());
    }
    for withdrawals in [0, 4] {
        let mut plan = forward()?;
        plan.withdrawals = withdrawals;
        assert!(plan.prepare().is_err());
    }
    let mut plan = forward()?;
    plan.windows = vec![1];
    assert!(plan.prepare().is_err());
    let mut plan = forward()?;
    plan.wallets[0].deposit_sats = SUBSIDY;
    assert!(plan.prepare().is_err());
    let mut plan = forward()?;
    plan.refunds.push(SUBSIDY);
    assert!(plan.prepare().is_err());
    Ok(())
}

#[test]
fn one_frame_schedule_covers_every_possible_wallet_load() -> Result<()> {
    let plan: Plan = serde_json::from_str(include_str!("eight/round.json"))?;
    let terms = plan.terms()?;
    assert_eq!(terms.withdrawal_slots(16, plan.windows.iter().copied())?, 4);
    assert!(terms.withdrawal_slots(16, [0].into_iter()).is_err());
    assert!(terms.withdrawal_slots(16, [9].into_iter()).is_err());
    // Compare against every feasible split of the public input counts
    // between one wallet and the others, including an unspent deposit.
    for first in 1..=terms.funders {
        for rest in 0..=8 {
            let widths = [first, rest];
            for pairs in 0..=terms.exits {
                let live = terms.exits + pairs;
                if live < terms.funders + first || live > terms.funders + first + rest {
                    continue;
                }
                let slots = terms
                    .withdrawal_slots(live, widths.into_iter().take(1 + usize::from(rest > 0)))?;
                let mut possible = 0;
                for own_pairs in 0..=pairs {
                    for single in 0..=1.min(terms.exits - pairs) {
                        let notes = 2 * own_pairs + single;
                        let surviving = usize::from(first != terms.funders);
                        if notes <= surviving + first + rest {
                            possible = possible.max(own_pairs + single);
                        }
                    }
                }
                assert_eq!(slots, possible);
            }
        }
    }
    Ok(())
}

#[test]
fn closing_slots_follow_live_notes_instead_of_wallet_count() -> Result<()> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rounds/receipts");
    let plan = Plan::read(&path)?;
    let terms = plan.terms()?;
    assert_eq!(plan.wallets.len(), 2);
    assert_eq!(terms.exits, 3);
    let slots = |live| terms.withdrawal_slots(live, plan.windows.iter().copied());
    assert_eq!(slots(4)?, 2);
    // Five payments, no surviving deposit and no single-input exit.
    // Three pairs in one wallet would need six notes. A sixth payment
    // can lift this limit without changing the number of live notes.
    assert_eq!(slots(6)?, 2);
    assert_eq!(terms.withdrawal_slots(6, [1; 6].into_iter())?, 3);
    assert!(slots(2).is_err());
    assert!(slots(7).is_err());
    assert!(terms.withdrawal_slots(4, std::iter::empty()).is_err());
    let mut wrong = plan;
    wrong.withdrawals = 5;
    assert!(wrong.terms().is_err());
    wrong.windows = vec![1; 3];
    wrong.withdrawals = 4;
    assert!(wrong.terms().is_err());
    Ok(())
}

#[test]
fn every_wallet_has_a_private_entry_in_each_window() -> Result<()> {
    use crate::{
        payments::{Directory, Instructions, Invoice},
        wallet::Wallet,
    };
    for fixture in [
        "forward",
        "paired",
        "combine",
        "batch",
        "eight",
        "receipts",
        "circulation",
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/rounds")
            .join(fixture);
        let plan = Plan::read(&path)?;
        let wallets = (0..plan.wallets.len())
            .map(|_| Wallet::new())
            .collect::<Vec<_>>();
        let mut invoices = wallets
            .iter()
            .zip(&plan.wallets)
            .map(|(w, spec)| Invoice::from_wallet(w, spec.deposit_sats))
            .collect::<Vec<_>>();
        invoices.sort_by_key(|invoice| (std::cmp::Reverse(invoice.deposit_sats), invoice.owner));
        let mut directory = Directory { plan, invoices };
        let mut counts = vec![0usize; directory.plan.windows.len()];
        for (w, spec) in wallets.iter().zip(&directory.plan.wallets) {
            let local = Instructions::load(directory.clone(), &path, w, spec.deposit_sats)?;
            for (step, count) in counts.iter_mut().enumerate() {
                *count += usize::from(local.active(step)?);
            }
            assert!(local.active(counts.len()).is_err());
        }
        assert_eq!(counts, directory.plan.windows);
        directory.plan.windows.push(1);
        let deposit = directory.plan.wallets[0].deposit_sats;
        assert!(Instructions::load(directory, &path, &wallets[0], deposit).is_err());
    }
    Ok(())
}
