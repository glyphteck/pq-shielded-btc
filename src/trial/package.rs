//! Pay a higher package fee on a frozen, funded stock publication.
//! One existing reward already gives the booster a spendable output.
//! No extra anchor, fresh payer signature or change to principal is needed.
use super::{sponsor::Bid, *};
use crate::StockRound;

#[derive(Serialize)]
pub struct PublicationPackage {
    pub carrier: Carrier,
    pub row: usize,
    pub target_sat_vb: u64,
    pub parent_vbytes: usize,
    pub parent_sats: u64,
    pub original_reveal_vbytes: usize,
    pub original_reveal_sats: u64,
    pub sponsored_reveal_vbytes: usize,
    pub sponsored_reveal_sats: u64,
    pub sponsor_cost_sats: u64,
    pub sponsor_limit_sats: u64,
    pub fee_handoff_bytes: usize,
    pub publication_and_settlement_sats: u64,
    pub parent: bitcoin::Txid,
    pub settlement: bitcoin::Txid,
    pub transfers: usize,
    pub payouts: usize,
    pub tip: bitcoin::BlockHash,
}

/// Replay the original verified recording up to a selected publication
/// parent. Fund a disposable coin on this alternate chain and bid for
/// the parent and its first reveal together. Stop at confirmed payouts.
pub fn accelerate(
    round: &StockRound,
    row: usize,
    rate: u64,
    max_sats: u64,
) -> Result<PublicationPackage> {
    ensure!(rate > RATE, "expected a higher package fee rate");
    let raw = Chain::decode(&round.blocks)?;
    let terms = Terms::from_blocks(&raw)?;
    ensure!(row < terms.funders, "unknown publication parent");
    // Before interpreting any fee, check the original authorized history
    // through the independent stock node, including its collections.
    let receipt = round.replay()?;
    let start = terms.ready() as usize;
    let parent_slot = start + row;
    let reveal_slot = start + terms.funders + row * terms.reveals_per_funder();
    let parent = &raw[parent_slot].txdata[1];
    let first = &raw[reveal_slot].txdata[1];
    let parent_id = parent.compute_txid();
    ensure!(
        first.input.iter().all(|i| {
            i.previous_output.txid == parent_id
                && i.previous_output.vout >= terms.layout.first() as u32
        }),
        "first reveal does not spend the selected rewards"
    );
    let parent_fee = terms.publication_fee(parent_slot as u32 + 1, parent)?;
    let old_fee = terms.publication_fee(reveal_slot as u32 + 1, first)?;
    let bid = Bid::package(rate, parent, parent_fee)?;

    let node = RegtestNode::import(Engine::Stock, &round.blocks[..parent_slot])?;
    let sponsor = Sponsor::generate();
    node.mine(1, &sponsor.address())?;
    let source = Coin::at(&node.block(node.height()?)?.txdata[0], 0)?;
    node.mine_empty(COINBASE_MATURITY)?;
    let change = Sponsor::generate();
    let budget = FeeBudget {
        source: &source,
        change: change.destination(),
        max_sats,
    };
    let (child, fee) = sponsor.increase(&budget, first, old_fee, bid)?;
    ensure!(parent_fee + fee >= rate * (parent.vsize() + child.vsize()) as u64);
    let point = parent.input[0].previous_output;
    let deposit = raw[..parent_slot]
        .iter()
        .flat_map(|b| &b.txdata)
        .find(|tx| tx.compute_txid() == point.txid)
        .context("missing publication deposit")?;
    let input = Coin::at(deposit, point.vout as usize)?;
    let (ticket, bytes) = FeeTicket::issue(
        &node,
        vec![input],
        None,
        (parent, parent_fee),
        (&child, fee),
        &budget,
    )?;
    ensure!(ticket.inspect(&node, &bytes)? == FeeStatus::Ready);
    ensure!(ticket.relay(&node, &bytes)? == FeeStatus::Pending);
    ensure!(ticket.relay(&node, &bytes)? == FeeStatus::Pending);
    node.mine_empty(1)?;
    ensure!(ticket.inspect(&node, &bytes)? == FeeStatus::Paid);
    ensure!(!node.unspent(&source)? && node.unspent(&Coin::at(&child, 0)?)?);

    // Every other parent and reveal keeps its original signed bytes. No
    // presigned payout depends on the fee-paying child's transaction id.
    let mut settlement_fee = receipt.settlement.miner_sats;
    for (i, block) in raw
        .iter()
        .enumerate()
        .take(terms.published() as usize)
        .skip(start)
    {
        let tx = &block.txdata[1];
        let original = terms.publication_fee(i as u32 + 1, tx)?;
        settlement_fee = settlement_fee
            .checked_sub(original)
            .context("inconsistent miner fees")?;
        if i > parent_slot && i != reveal_slot {
            node.broadcast_and_mine(tx, node.height()? + 1, original)?;
        }
    }
    let joint = &raw[terms.published() as usize].txdata[1];
    let id = joint.compute_txid();
    node.broadcast_and_mine(joint, node.height()? + 1, settlement_fee)?;
    let tip = Checkpoint {
        height: node.height()?,
        hash: node.block(node.height()?)?.block_hash(),
    };
    ensure!(tip.hash != raw[terms.published() as usize].block_hash());
    let network = Network::Regtest;
    let mut index = Index::new(
        network,
        Checkpoint {
            height: 0,
            hash: genesis_block(network).block_hash(),
        },
        [],
    )?;
    for height in 1..=tip.height {
        index.append(&node.block(height)?)?;
    }
    let evidence = index.receipt(network, tip, id)?;
    let chain = evidence.verify(network, tip)?;
    ensure!(chain.transaction(parent_id)? == parent);
    ensure!(chain.transaction(child.compute_txid())? == &child);
    ensure!(chain.transaction(id)? == joint);
    let history = chain.payment(id)?;
    ensure!(history.payouts == receipt.settlement.payouts);
    ensure!(history.transfers == receipt.settlement.transfers);
    ensure!(history.ledger.tree().root() == receipt.note_root && history.ledger.balance() == 0);
    for output in &history.payouts {
        ensure!(node.unspent(output)?, "missing confirmed payout");
    }
    node.stop()?;
    let extra = fee - old_fee;
    Ok(PublicationPackage {
        carrier: terms.layout.carrier(),
        row,
        target_sat_vb: rate,
        parent_vbytes: parent.vsize(),
        parent_sats: parent_fee,
        original_reveal_vbytes: first.vsize(),
        original_reveal_sats: old_fee,
        sponsored_reveal_vbytes: child.vsize(),
        sponsored_reveal_sats: fee,
        sponsor_cost_sats: extra,
        sponsor_limit_sats: max_sats,
        fee_handoff_bytes: bytes.len(),
        publication_and_settlement_sats: receipt.settlement.miner_sats + extra,
        parent: parent_id,
        settlement: id,
        transfers: history.transfers,
        payouts: history.payouts.len(),
        tip: tip.hash,
    })
}
