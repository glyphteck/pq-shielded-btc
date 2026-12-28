use super::Plan;
use anyhow::Result;

#[test]
fn extra_receipts_are_priced_before_payment_or_exit() -> Result<()> {
    let input = || serde_json::from_str::<Plan>(include_str!("consolidate.json"));
    let mut plan = input()?;
    let schedule = plan.check()?;
    assert_eq!(schedule.before_payment, [0, 0, 0]);
    assert_eq!(schedule.before_withdrawal, [1]);
    assert_eq!(schedule.quote()?.pool_fees_sats, 5 * super::PROOF_FEE);
    let mut order = input()?.payments.remove(0);
    order.from = "bob".into();
    order.recipients[0].to = "charlie".into();
    plan.payments.push(order);
    plan.withdrawals = vec!["charlie".into()];
    let schedule = plan.check()?;
    assert_eq!(schedule.before_payment, [0, 0, 0, 1]);
    assert_eq!(schedule.before_withdrawal, [0]);
    let mut plan = input()?;
    for payment in &mut plan.payments {
        payment.recipients[0].range.min_sats = 90_000;
    }
    assert!(plan.check().is_err());
    Ok(())
}

#[test]
fn preflight_counts_every_proof_signature_and_miner_fee() -> Result<()> {
    let read = |json: &str| -> Result<_> { serde_json::from_str::<Plan>(json)?.check()?.quote() };
    let paired = read(include_str!("paired.json"))?;
    assert_eq!((paired.proofs, paired.signatures), (2, 2));
    assert_eq!((paired.deposits, paired.personal_spends), (1, 1));
    assert_eq!(paired.pool_fees_sats, 272_000);
    assert_eq!(
        (paired.deposit_fees_sats, paired.personal_fees_sats),
        (14_418, 3_106)
    );
    assert_eq!(paired.split_fees_sats, 0);
    assert_eq!(paired.total_miner_fees_sats, 289_524);

    let merge = read(include_str!("consolidate.json"))?;
    assert_eq!((merge.proofs, merge.signatures), (5, 2));
    assert_eq!(merge.total_miner_fees_sats, 697_524);

    // Includes a payment with a public payout, two split claims and
    // three deposits into an existing pool. Each payout is swept once.
    let full = read(include_str!("funded.json"))?;
    assert_eq!((full.deposits, full.personal_spends), (4, 4));
    assert_eq!((full.proofs, full.signatures), (12, 9));
    assert_eq!(
        (full.pool_fees_sats, full.deposit_fees_sats),
        (816_000, 431_418)
    );
    assert_eq!(
        (full.split_fees_sats, full.personal_fees_sats),
        (411_192, 12_424)
    );
    assert_eq!(full.total_miner_fees_sats, 1_671_034);
    Ok(())
}

#[test]
fn payment_plans_only_require_wallets_orders_and_amounts() -> Result<()> {
    let sample: Plan = serde_json::from_str(include_str!("funded.json"))?;
    sample.check()?;
    assert_eq!(sample.sources(), 5);
    let receive: Plan = serde_json::from_str(include_str!("receive.json"))?;
    receive.check()?;
    assert_eq!(receive.sources(), 1);
    assert!(receive.split.is_none());
    Ok(())
}

#[test]
fn paired_spend_exhausts_its_inputs_and_keeps_the_other_recipient_backed() -> Result<()> {
    let paired = || serde_json::from_str::<Plan>(include_str!("paired.json"));
    paired()?.check()?;
    let mut plan = paired()?;
    plan.deposits[0].sats += 1;
    assert!(plan.check().is_err());
    let mut plan = paired()?;
    plan.payments[0].recipients[0].range.min_sats -= 1;
    assert!(plan.check().is_err());
    let mut plan = paired()?;
    plan.payments[0].recipients[1].to = "bob".into();
    assert!(plan.check().is_err());
    let mut plan = paired()?;
    plan.withdrawals = vec!["alice".into()];
    assert!(plan.check().is_err());
    Ok(())
}

#[test]
fn reject_impossible_orders_before_any_proving_work() -> Result<()> {
    let receive = || serde_json::from_str::<Plan>(include_str!("receive.json"));
    let mut plan = receive()?;
    plan.payments[0].recipients[0].range.max_sats = plan.deposits[0].sats;
    assert!(plan.check().is_err());
    let mut plan = receive()?;
    plan.payments[0].recipients[0].range.min_sats =
        plan.payments[0].recipients[0].range.max_sats + 1;
    assert!(plan.check().is_err());
    let mut plan = receive()?;
    plan.withdrawals.push(plan.withdrawals[0].clone());
    assert!(plan.check().is_err());
    let mut plan = receive()?;
    plan.payments[0].from = "unknown".into();
    assert!(plan.check().is_err());
    let mut plan = receive()?;
    plan.payments[0].withdrawal_sats = Some(1);
    assert!(plan.check().is_err());
    let mut plan = receive()?;
    plan.payments[0].recipients[0].range.min_sats = super::PROOF_FEE + 1;
    assert!(plan.check().is_err());
    let mut plan = receive()?;
    plan.deposits[0].sats = super::SUBSIDY - 1;
    assert!(plan.check().is_err());
    let mut plan = receive()?;
    plan.split = Some(super::Claims {
        first_claim_sats: super::PROOF_FEE + 1,
    });
    assert!(plan.check().is_err());
    Ok(())
}
