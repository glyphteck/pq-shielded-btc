use super::Plan;
use anyhow::Result;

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
fn reject_impossible_orders_before_any_proving_work() -> Result<()> {
    let receive = || serde_json::from_str::<Plan>(include_str!("receive.json"));
    let mut plan = receive()?;
    plan.payments[0].range.max_sats = plan.deposits[0].sats;
    assert!(plan.check().is_err());
    let mut plan = receive()?;
    plan.payments[0].range.min_sats = plan.payments[0].range.max_sats + 1;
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
    plan.payments[0].range.min_sats = super::PROOF_FEE + 1;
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
