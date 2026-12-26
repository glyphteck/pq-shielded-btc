//! Restore independently funded wallets and spend from both ends of the pool.
use crate::{
    chain::{PROOF_FEE, mine, owner_fee},
    funded::{
        HALVING_INTERVAL, Ledger, check_deposit, check_payout, fund, payout_key, restore_pool,
    },
    participant::{Account, AmountRange, Expected, Funding, Intent},
    program::Programs,
};
use anyhow::{Context, Result, ensure};
use glyphteck_payments::Payment;
use glyphteck_regtest::{Coin, Engine, RegtestNode as Node};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Exercise {
    accounts: u32,
    deposit_sats: u64,
    payment: AmountRange,
}

pub fn run(store: &glyphteck_delivery::recovery::Store, path: &std::path::Path) -> Result<()> {
    let plan: Exercise = glyphteck_regtest::round::read(path)?;
    let count = plan.accounts;
    let deposit = plan.deposit_sats;
    ensure!(
        (2..HALVING_INTERVAL).contains(&count),
        "need distinct first and last full-subsidy accounts"
    );
    check_deposit(deposit, true)?;
    check_deposit(deposit, false)?;
    plan.payment.check(
        deposit
            .checked_sub(PROOF_FEE)
            .context("deposit below fee")?,
    )?;
    check_payout(
        (2 * plan.payment.min_sats)
            .checked_sub(PROOF_FEE)
            .context("combined withdrawal fee")?,
    )?;
    store.remember(
        "plan",
        &glyphteck_delivery::local::encode(&plan)?,
        || Ok(()),
    )?;
    let app = Programs::pinned()?.pool;
    let (node, owners, sources) = fund(store, count)?;
    let first = node.height()? + 1;
    let last = first + count - 1;
    let mut inputs = sources.into_iter();
    let mut ledger = Ledger::start(
        &node,
        first,
        app.id(),
        inputs.next().context("first coin")?,
        deposit,
    )?;
    for (i, funding) in inputs.enumerate() {
        println!("adding deposit {} of {count}", i + 2);
        ledger.add(&node, first + 1 + i as u32, funding, deposit)?;
    }
    ensure!(ledger.tip.state.positions == u64::from(count));
    ensure!(ledger.tip.coin.sats() == u64::from(count) * deposit);
    drop(owners);
    let root = ledger.tip.state.root();
    let blocks = node.blocks(last)?;
    node.stop()?;
    drop(ledger);
    let node = Node::import(Engine::Proof, &blocks)?;
    let mut ledger = restore_pool(&node)?;
    ensure!(ledger.tip.state.root() == root);
    let owners = (1..=count)
        .map(|i| Account::resume(store, &format!("source-{i}")))
        .collect::<Result<Vec<_>>>()?;
    for owner in &owners {
        ledger.check(owner, Expected::Deposit(deposit))?;
    }
    println!("all {count} wallets recovered their deposits in fresh processes");
    let recipient = Account::new(store, "recipient")?;
    for idx in [0, count as usize - 1] {
        ledger.pay(
            &node,
            &owners[idx],
            Intent::Pay {
                to: recipient.invoice()?,
                range: plan.payment,
                withdrawal: None,
            },
        )?;
        ledger.check(&owners[idx], Expected::Notes(1))?;
    }
    ledger.check(&recipient, Expected::Notes(2))?;
    let before_exit = ledger.tip.state.root();
    let withdrawal_height = node.height()? + 1;
    let tx = ledger.pay(&node, &recipient, Intent::Close)?;
    ledger.check(&recipient, Expected::Notes(0))?;
    let key = payout_key(&recipient, &tx)?;
    let coin = Coin::at(&tx, 1)?;
    let value = coin.sats();
    ensure!(value > 0);
    let sweep = Funding::collect(vec![Funding { key, coin }])?
        .pop()
        .context("missing payout")?;
    mine(&node, &sweep, node.height()? + 1, owner_fee(&sweep))?;
    node.check_rollback(withdrawal_height, |short| {
        let old = restore_pool(short)?;
        ensure!(old.tip.state.root() == before_exit);
        old.check(&recipient, Expected::Notes(2))
    })?;
    let restored = restore_pool(&node)?;
    ensure!(restored.tip.state.root() == ledger.tip.state.root());
    ensure!(restored.tip.coin.sats() + value + 3 * PROOF_FEE == u64::from(count) * deposit);
    ensure!(node.unspent(&Coin::at(&sweep, 0)?)?);
    restored.check(&recipient, Expected::Notes(0))?;
    println!(
        "{count} live deposits   {} positions   {} blocks   {} remaining sats   {} sats collected   tip {}",
        restored.tip.state.positions,
        node.height()?,
        restored.tip.coin.sats(),
        sweep.output[0].value.to_sat(),
        node.block(node.height()?)?.block_hash()
    );
    node.stop()
}
