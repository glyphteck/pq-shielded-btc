//! A public regtest transcript. No accounts, exported keys, signing server or remote RPC.
pub mod carrier;
mod replay;
mod wallet;

use crate::{
    funding::{self, Coin},
    regtest::Node,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Address, Block, OutPoint, Transaction, TxOut,
    blockdata::constants::COINBASE_MATURITY,
    consensus::{deserialize, encode::serialize_hex, serialize},
};
use glyphteck_bitcoin::bitcoin_data::{self, Filters, Record};
use glyphteck_pool::{Action, History, MAX_OUTPUTS, Profile, Proposal};
use glyphteck_regtest::spending;
use glyphteck_shrincs::{Key, OneUse};
use sba_indexer::ChainSource;
use serde::{Deserialize, Serialize};
use std::time::Instant;
use wallet::Backup;

const FUNDING: u32 = COINBASE_MATURITY + 2;
const OPEN: u32 = FUNDING + 1;
const SINGLE: u32 = OPEN + 3;
const BATCH: u32 = SINGLE + 1;
const EXIT: u32 = BATCH + 1;
const DELIVERED: u32 = EXIT + 1;

const DEPOSIT: u64 = 100_000_000;
const PAYMENT: u64 = 1_100_000;
const PUBLISHED: usize = MAX_OUTPUTS - 1;
const WITHDRAW: u64 = 400_000;
const EXIT_FEE: u64 = 50_000;
const CASH_FEE: u64 = 2_000;

// Both negative examples use only public Bitcoin data.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transcript {
    blocks: Vec<String>,
    competing_withdrawal: String,
    unauthorized_block: String,
}

fn mined(node: &Node, height: u32) -> Result<Transaction> {
    let block = node.block(height)?;
    let data = bitcoin_data::extract(
        &serialize(&block),
        true,
        &Filters {
            ordinals: false,
            op_return: true,
            content_type: None,
        },
    )
    .map_err(anyhow::Error::msg)?;
    ensure!(data.id == block.block_hash().to_string() && data.transactions == 2);
    let tx = block.txdata.get(1).context("missing pool transaction")?;
    if height == OPEN {
        ensure!(
            data.entries.iter().any(|e| {
                let Record::OpReturn(op) = &e.record else {
                    return false;
                };
                e.transaction_index == Some(1)
                    && e.txid == tx.compute_txid().to_string()
                    && e.index == 1
                    && op.push_only
                    && !op.malformed
                    && op.chunks.len() == 1
            }),
            "L1 decoder missed the opening"
        );
    }
    Ok(tx.clone())
}

fn publish(node: &Node, miner: &Address, tx: &Transaction, height: u32) -> Result<()> {
    node.require_spendable(tx)
        .with_context(|| format!("candidate for block {height}"))?;
    node.publish(tx)?;
    node.mine(1, miner)?;
    ensure!(*tx == mined(node, height)?);
    Ok(())
}

fn archive(node: &Node, through: u32) -> Result<Vec<String>> {
    ensure!(node.rpc.tip()?.height == through);
    (1..=through)
        .map(|i| Ok(serialize_hex(&node.block(i)?)))
        .collect()
}

fn import(node: &Node, blocks: &[String]) -> Result<()> {
    for raw in blocks {
        node.submit(raw)?;
    }
    ensure!(node.rpc.tip()?.height as usize == blocks.len());
    Ok(())
}

fn rescan(node: &Node) -> Result<History> {
    let mut h = History::from_opening(&mined(node, OPEN)?)?;
    for i in OPEN + 1..=node.rpc.tip()?.height.min(EXIT) {
        h.apply(&mined(node, i)?)?;
    }
    Ok(h)
}

struct Funding {
    key: OneUse,
    outpoint: OutPoint,
    coin: TxOut,
}

impl Funding {
    fn send(
        self,
        node: &Node,
        miner: &Address,
        height: u32,
        ledger: &mut History,
        p: &Proposal,
    ) -> Result<()> {
        let mut tx = ledger.build(p, Some(self.outpoint))?;
        self.key.sign(&mut tx, 1, &[ledger.coin(), self.coin])?;
        publish(node, miner, &tx, height)?;
        ledger.apply(&tx)
    }
}

fn fund(node: &Node, miner: &Address) -> Result<[Funding; 5]> {
    let coin = Coin::mine(node)?;
    node.mine(COINBASE_MATURITY, miner)?;
    let amounts = [
        DEPOSIT + 2_000,
        DEPOSIT + 1_000,
        DEPOSIT + 1_000,
        60_000,
        95_000,
    ];
    let keys = amounts
        .map(|_| OneUse::new())
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    let outputs = keys.iter().zip(amounts).map(|(k, v)| k.output(v)).collect();
    let parent = coin.fund(outputs)?;
    publish(node, miner, &parent, FUNDING)?;
    let id = parent.compute_txid();
    let coins = keys
        .into_iter()
        .enumerate()
        .map(|(i, key)| Funding {
            key,
            outpoint: OutPoint::new(id, i as u32),
            coin: parent.output[i].clone(),
        })
        .collect::<Vec<_>>();
    coins
        .try_into()
        .map_err(|_| anyhow::anyhow!("unexpected funding count"))
}

// All sender and publisher secrets end their lifetime here. Only one recipient's
// original backup crosses into the recovery exercise, alongside the public blocks.
fn payments(profile: Profile) -> Result<(Vec<String>, String, Backup)> {
    let node = Node::pool()?;
    let miner = funding::address(&funding::wallet()?, 0)?;
    let [first, second, third, small, large] = fund(&node, &miner)?;
    let a = Backup::new(profile);
    let b = Backup::new(profile);
    let mut genesis = spending(
        first.outpoint,
        History::opening(profile, first.outpoint, a.deposit(DEPOSIT)?)?,
    );
    first.key.sign(&mut genesis, 0, &[first.coin])?;
    publish(&node, &miner, &genesis, OPEN)?;
    let mut h = History::from_opening(&genesis)?;
    second.send(
        &node,
        &miner,
        OPEN + 1,
        &mut h,
        &Proposal::deposit(profile, b.deposit(DEPOSIT)?),
    )?;
    let other = Backup::new(profile);
    third.send(
        &node,
        &miner,
        OPEN + 2,
        &mut h,
        &Proposal::deposit(profile, other.deposit(DEPOSIT)?),
    )?;
    ensure!(h.balance() == 3 * DEPOSIT && h.notes().len() == 3);

    let one = Backup::new(profile);
    let recipients: Vec<_> = (0..PUBLISHED).map(|_| Backup::new(profile)).collect();
    let targets: Vec<_> = recipients
        .iter()
        .enumerate()
        .map(|(i, r)| (r.address(), PAYMENT + 11 * i as u64))
        .collect();
    // These two independent senders both spend against the three-note anchor.
    let start = Instant::now();
    let single = a.pay(&h, &[(one.address(), PAYMENT)], 0)?;
    let single_time = start.elapsed();
    let start = Instant::now();
    let batch = b.pay(&h, &targets, 0)?;
    println!(
        "[{}] wallet construction, one recipient {single_time:.2?}, {PUBLISHED} recipients {:.2?}",
        profile.name(),
        start.elapsed()
    );
    let alternative = a.withdraw(&h, DEPOSIT - EXIT_FEE, EXIT_FEE)?;
    let conflict = h.build(&alternative, None)?;
    node.require_spendable(&conflict)?;
    small.send(&node, &miner, SINGLE, &mut h, &single)?;
    ensure!(
        h.build(&alternative, None).is_err(),
        "spent note accepted twice"
    );
    ensure!(a.one(&h)?.value == (DEPOSIT - PAYMENT) && one.one(&h)?.value == PAYMENT);

    // Rebuild the public witnesses after the other sender won the outpoint race.
    large.send(&node, &miner, BATCH, &mut h, &batch)?;
    let total: u64 = targets.iter().map(|(_, v)| v).sum();
    ensure!(b.one(&h)?.value == (DEPOSIT - total));
    let mut sent = b.sent(&h);
    sent.sort_unstable();
    ensure!(sent == targets.iter().map(|(_, v)| *v).collect::<Vec<_>>());
    for (wallet, (_, value)) in recipients.iter().zip(&targets) {
        ensure!(wallet.one(&h)?.value == *value);
    }
    ensure!(other.one(&h)?.value == DEPOSIT && Backup::new(profile).scan(&h)?.is_empty());
    println!(
        "all {PUBLISHED} batch recipients recovered their own amounts and the payer recovered change"
    );
    let blocks = archive(&node, BATCH)?;
    node.stop()?;
    Ok((
        blocks,
        serialize_hex(&conflict),
        recipients.into_iter().next().context("recipient")?,
    ))
}

// An unmodified HashCover node has no witness-v3 rule. Ask its miner to spend the
// complete balance without a signature, opening or proof, ignoring relay policy.
fn control(blocks: &[String]) -> Result<String> {
    let node = Node::start()?;
    import(&node, blocks)?;
    let h = rescan(&node)?;
    let miner = funding::address(&funding::wallet()?, 0)?;
    let theft = spending(h.tip(), vec![Key::random()?.output(h.balance() - 1_000)]);
    ensure!(h.check(&theft).is_err());
    let block = node.mine_explicit(&miner, &theft)?;
    node.stop()?;
    Ok(serialize_hex(&block))
}

fn recover(blocks: &[String], recipient: Backup) -> Result<Vec<String>> {
    let node = Node::pool()?;
    import(&node, blocks)?;
    let miner = funding::address(&funding::wallet()?, 0)?;
    let hash = node.block(BATCH)?.block_hash();
    node.invalidate(hash)?;
    ensure!(
        recipient.scan(&rescan(&node)?)?.is_empty(),
        "detached payment appeared"
    );
    node.reconsider(hash)?;
    let mut h = rescan(&node)?;
    ensure!(recipient.one(&h)?.value == PAYMENT);
    let start = Instant::now();
    let proposal = recipient.withdraw(&h, WITHDRAW, EXIT_FEE)?;
    println!(
        "backup-only withdrawal construction {:.2?}",
        start.elapsed()
    );
    let exit = h.build(&proposal, None)?;
    publish(&node, &miner, &exit, EXIT)?;
    h.apply(&exit)?;
    ensure!(recipient.one(&h)?.value == (PAYMENT - WITHDRAW - EXIT_FEE));

    // Recover the key from the original backup and mined nullifier, then actually
    // spend the released coin. Do not reuse an in-memory key from the proof builder.
    let recorded = Proposal::read(&mined(&node, EXIT)?)?;
    let Action::Spend(s) = recorded.action else {
        anyhow::bail!("missing spend")
    };
    let key = recipient.payout_key(&s.nullifier)?;
    ensure!(key.output(WITHDRAW) == exit.output[1]);
    let mut spend = spending(
        OutPoint::new(exit.compute_txid(), 1),
        vec![Key::random()?.output(WITHDRAW - CASH_FEE)],
    );
    key.sign(&mut spend, &exit.output[1])?;
    publish(&node, &miner, &spend, DELIVERED)?;
    let all = archive(&node, DELIVERED)?;
    node.stop()?;
    println!(
        "backup recovered {PAYMENT} sats, paid {WITHDRAW}, fee {EXIT_FEE}, change {}",
        PAYMENT - WITHDRAW - EXIT_FEE
    );
    Ok(all)
}

pub fn create(profile: Profile) -> Result<Transcript> {
    let (blocks, competing_withdrawal, recipient) = payments(profile)?;
    let unauthorized_block = control(&blocks)?;
    let blocks = recover(&blocks, recipient)?;
    Ok(Transcript {
        blocks,
        competing_withdrawal,
        unauthorized_block,
    })
}
