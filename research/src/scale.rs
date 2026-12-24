//! A live regtest exercise past the previous limit. Every deposit has its own
//! funding coin, account process and confirmed transaction. No synthetic roots.
use crate::{
    chain::{PROOF_FEE, mine, owner_fee},
    funded::{DEPOSIT, Ledger, fund, payout_key},
    participant::{Account, Expected, Funding, Intent},
    program::Programs,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Transaction, blockdata::constants::COINBASE_MATURITY};
use glyphteck_binding::Hash;
use glyphteck_payments::Payment;
use glyphteck_regtest::{Coin, Engine, RegtestNode as Node};

const COUNT: u32 = 65;
const FIRST: u32 = COUNT + COINBASE_MATURITY + 1;
const LAST: u32 = FIRST + COUNT - 1;

fn funding(node: &Node, h: u32) -> Result<Coin> {
    Coin::at(&node.block(h)?.txdata[0], 0)
}

fn transaction(node: &Node, h: u32) -> Result<Transaction> {
    let mut block = node.block(h)?;
    ensure!(block.txdata.len() == 2);
    block.txdata.pop().context("missing payment")
}

fn rebuild(node: &Node, image: Hash) -> Result<Ledger> {
    let tx = transaction(node, FIRST)?;
    let mut ledger = Ledger::opening(image, &funding(node, 1)?, &tx)?;
    let height = node.height()?;
    for h in FIRST + 1..=height.min(LAST + 3) {
        let extra = if h <= LAST {
            Some(funding(node, 1 + h - FIRST)?)
        } else {
            None
        };
        ledger.apply(&transaction(node, h)?, extra.as_ref())?;
    }
    ensure!(node.unspent(&ledger.tip.coin)?);
    Ok(ledger)
}

pub fn run(store: &glyphteck_delivery::recovery::Store) -> Result<()> {
    let app = Programs::pinned()?.pool;
    let (node, owners, sources) = fund(store, COUNT)?;
    let mut inputs = sources.into_iter();
    let mut ledger = Ledger::start(&node, FIRST, app.id(), inputs.next().context("first coin")?)?;
    for (i, funding) in inputs.enumerate() {
        println!("adding deposit {} of {COUNT}", i + 2);
        ledger.add(&node, FIRST + 1 + i as u32, funding)?;
    }
    ensure!(ledger.tip.state.positions == u64::from(COUNT));
    ensure!(ledger.tip.coin.sats() == u64::from(COUNT) * DEPOSIT);
    drop(owners);
    let root = ledger.tip.state.root();
    let blocks = node.blocks(LAST)?;
    node.stop()?;
    drop(ledger);
    let node = Node::import(Engine::Proof, &blocks)?;
    let mut ledger = rebuild(&node, app.id())?;
    ensure!(ledger.tip.state.root() == root);
    let owners = (1..=COUNT)
        .map(|i| Account::resume(store, &format!("source-{i}")))
        .collect::<Result<Vec<_>>>()?;
    for owner in &owners {
        ledger.check(owner, Expected::Deposit(DEPOSIT))?;
    }
    println!("all {COUNT} wallets recovered their deposits in fresh processes");
    let recipient = Account::new(store, "recipient")?;
    for (offset, idx) in [0, COUNT as usize - 1].into_iter().enumerate() {
        let tx = owners[idx].spend(
            &ledger.tip,
            &ledger.deliveries,
            Intent::Pay {
                to: recipient.invoice()?,
                withdrawal: None,
            },
        )?;
        mine(&node, &tx, LAST + 1 + offset as u32, PROOF_FEE)?;
        ledger.apply(&tx, None)?;
        ledger.check(&owners[idx], Expected::Notes(1))?;
    }
    ledger.check(&recipient, Expected::Notes(2))?;
    let before_exit = ledger.tip.state.root();
    let tx = recipient.spend(&ledger.tip, &ledger.deliveries, Intent::Close)?;
    mine(&node, &tx, LAST + 3, PROOF_FEE)?;
    ledger.apply(&tx, None)?;
    ledger.check(&recipient, Expected::Notes(0))?;
    let key = payout_key(&recipient, &tx)?;
    let coin = Coin::at(&tx, 1)?;
    let value = coin.sats();
    ensure!(value > 0);
    let sweep = Funding::collect(vec![Funding { key, coin }])?
        .pop()
        .context("missing payout")?;
    mine(&node, &sweep, LAST + 4, owner_fee(&sweep))?;
    node.check_rollback(LAST + 3, |short| {
        let old = rebuild(short, app.id())?;
        ensure!(old.tip.state.root() == before_exit);
        old.check(&recipient, Expected::Notes(2))
    })?;
    let restored = rebuild(&node, app.id())?;
    ensure!(restored.tip.state.root() == ledger.tip.state.root());
    ensure!(restored.tip.coin.sats() + value + 3 * PROOF_FEE == u64::from(COUNT) * DEPOSIT);
    ensure!(node.unspent(&Coin::at(&sweep, 0)?)?);
    restored.check(&recipient, Expected::Notes(0))?;
    println!(
        "{COUNT} live deposits   {} positions   {} blocks   {} remaining sats   {} sats collected   tip {}",
        restored.tip.state.positions,
        node.height()?,
        restored.tip.coin.sats(),
        sweep.output[0].value.to_sat(),
        node.block(node.height()?)?.block_hash()
    );
    node.stop()
}
