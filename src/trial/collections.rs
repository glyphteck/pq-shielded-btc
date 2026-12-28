//! Compare confirmation schedules with the same signed transactions.
use crate::{
    Receipt, StockRound,
    carrier::{mine_collections, pending_collections},
    chain::Chain,
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::Transaction;
use glyphteck_regtest::{Engine, RegtestNode};
use std::{collections::BTreeMap, num::NonZeroUsize};

#[derive(Debug, serde::Serialize)]
pub struct CollectionTiming {
    pub recorded_blocks: Vec<usize>,
    pub replayed_blocks: Vec<usize>,
    pub payout_vbytes: usize,
    pub payout_miner_sats: u64,
}

/// Change only the collection schedule. Both complete histories must
/// produce identical receipts except for the final bitcoin block hash.
/// Counts and costs describe payouts, excluding later service collections.
pub fn collections(round: &StockRound, width: NonZeroUsize) -> Result<CollectionTiming> {
    let original = round.replay()?;
    let paid = &original.settlement;
    let (prefix, tail) = round.blocks.split_at(paid.height as usize);
    let mut payouts = paid
        .payouts
        .iter()
        .map(|c| (c.point, c.sats()))
        .collect::<BTreeMap<_, _>>();
    let mut payout_miner_sats = 0;
    let mut recorded_blocks = Vec::new();
    let mut spends = vec![];
    let mut service = vec![];
    for block in Chain::decode(tail)? {
        let before = spends.len();
        for tx in block.txdata.into_iter().skip(1) {
            let [input] = tx.input.as_slice() else {
                bail!("expected separate collections")
            };
            if let Some(sats) = payouts.remove(&input.previous_output) {
                payout_miner_sats += sats
                    .checked_sub(tx.output[0].value.to_sat())
                    .context("negative collection fee")?;
                spends.push(tx);
            } else {
                // The original replay checked the complete set of service coins.
                service.push(tx);
            }
        }
        if spends.len() > before {
            recorded_blocks.push(spends.len() - before);
        }
    }
    ensure!(
        payouts.is_empty() && !spends.is_empty(),
        "incomplete payout spends"
    );
    spends.sort_unstable_by_key(Transaction::compute_txid);
    let node = RegtestNode::import(Engine::Stock, prefix)?;
    let mut replayed_blocks = Vec::new();
    for group in spends.chunks(width.get()) {
        mine_collections(&node, group)?;
        replayed_blocks.push(group.len());
    }
    if !service.is_empty() {
        mine_collections(&node, &service)?;
    }
    let comparison = CollectionTiming {
        recorded_blocks,
        replayed_blocks,
        payout_vbytes: spends.iter().map(Transaction::vsize).sum(),
        payout_miner_sats,
    };
    spends.extend(service);
    node.check_rollback(paid.height + 1, |short| pending_collections(short, &spends))?;
    for coin in &paid.payouts {
        ensure!(!node.unspent(coin)?, "collection absent after rollback");
    }
    let regrouped = StockRound {
        blocks: node.blocks(node.height()?)?,
        unspent_scripts: round.unspent_scripts.clone(),
    };
    node.stop()?;
    let replayed = regrouped.replay()?;
    let expected = Receipt {
        tip: replayed.tip,
        ..original
    };
    ensure!(replayed == expected, "receipt changed");
    Ok(comparison)
}
