use super::{Plan, SUBSIDY, WalletSpec};
use anyhow::Result;

fn forward() -> Result<Plan> {
    Ok(serde_json::from_str(include_str!("forward/round.json"))?)
}

#[test]
fn groups_use_the_pinned_verifier_without_padding_the_sender_list() -> Result<()> {
    let mut plan = forward()?;
    plan.wallets = (1..=6)
        .map(|i| WalletSpec {
            name: format!("owner_{i}"),
            deposit_sats: 1_000_000 + i,
        })
        .collect();
    plan.fragments_per_funder = 3;
    let names = plan
        .wallets
        .iter()
        .map(|w| w.name.clone())
        .collect::<Vec<_>>();
    plan.batches = vec![names.clone()];
    let ready = plan.prepare()?;
    assert_eq!(
        ready.batches.iter().map(Vec::len).collect::<Vec<_>>(),
        [4, 1, 1]
    );
    assert_eq!(
        ready.batches.into_iter().flatten().collect::<Vec<_>>(),
        names
    );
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
    let mut plan = forward()?;
    plan.batches[0].push("alice".into());
    assert!(plan.prepare().is_err());
    let mut plan = forward()?;
    plan.batches[0] = vec!["unknown".into()];
    assert!(plan.prepare().is_err());
    let mut plan = forward()?;
    plan.batches.reverse();
    assert!(plan.prepare().is_err());
    let mut plan = forward()?;
    plan.wallets[0].deposit_sats = SUBSIDY;
    assert!(plan.prepare().is_err());
    let mut plan = forward()?;
    plan.refunds.push(SUBSIDY);
    assert!(plan.prepare().is_err());
    Ok(())
}
