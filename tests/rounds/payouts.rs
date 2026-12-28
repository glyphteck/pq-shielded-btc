//! Reuse the exact signatures from the public recording. No wallet signer.
use super::*;
use crate::{StockRound, chain::Chain, plan::Terms};
use bitcoin::consensus::serialize;
use glyphteck_regtest::{Engine, RegtestNode};

fn recorded() -> Result<StockRound> {
    StockRound::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/regtest.json"
    ))
}

fn payments(round: &StockRound) -> Result<(&[String], Vec<Coin>, Transaction)> {
    let blocks = Chain::decode(&round.blocks)?;
    let terms = Terms::from_blocks(&blocks)?;
    let height = terms.settled() as usize;
    let (joint, sweeps) = crate::recordings::collections(&blocks)?;
    ensure!(sweeps.len() == terms.exits);
    let coins = (0..terms.exits)
        .map(|i| Coin::at(joint, i))
        .collect::<Result<_>>()?;
    Ok((&round.blocks[..height], coins, sweeps[0].clone()))
}

fn indexed(blocks: &[String]) -> Result<Index> {
    let net = Network::Regtest;
    let before = Checkpoint {
        height: 0,
        hash: genesis_block(net).block_hash(),
    };
    let mut index = Index::new(net, before, [])?;
    for block in Chain::decode(blocks)? {
        index.append(&block)?;
    }
    Ok(index)
}

#[test]
fn a_retry_cannot_link_two_sweeps() -> Result<()> {
    let (_, outputs, tx) = payments(&recorded()?)?;
    let seed = Backup::new(b"disposable wallet")?;
    let to = &tx.output[0].script_pubkey;
    let other = crate::pqsb::pay([11; 32], 0).script_pubkey;
    reserve_destination(&seed, outputs[0].point, to)?;
    reserve_destination(&seed.clone(), outputs[0].point, to)?;
    assert!(reserve_destination(&seed, outputs[1].point, to).is_err());
    reserve_destination(&seed, outputs[1].point, &other)?;
    assert!(reserve_destination(&seed, outputs[0].point, &other).is_err());
    Ok(())
}

#[test]
fn a_signature_is_not_a_spendable_balance() -> Result<()> {
    let (_, outputs, tx) = payments(&recorded()?)?;
    let key = Backup::new(b"disposable record")?;
    let coin = &outputs[0];
    let id = tx.compute_txid();
    assert_eq!(state(coin, &key, true, None, None)?, Status::Unspent);
    assert_eq!(
        state(coin, &key, true, Some(&tx), None)?,
        Status::OtherSpend(id)
    );
    let record = key.reopen()?;
    assert!(
        record
            .decide(b"sweep", |_| anyhow::bail!("interrupted"))
            .is_err()
    );
    assert_eq!(state(coin, &key, true, None, None)?, Status::Signing);
    record.decide(b"sweep", |_| Ok(serialize(&tx)))?;
    assert_eq!(state(coin, &key, true, None, None)?, Status::Signed(id));
    assert_eq!(
        state(coin, &key, true, Some(&tx), None)?,
        Status::InMempool(id)
    );
    let mut changed = tx.clone();
    changed.input[0].witness.clear();
    assert_eq!(changed.compute_txid(), id);
    assert_eq!(
        state(coin, &key, true, Some(&changed), None)?,
        Status::OtherSpend(id)
    );
    assert_eq!(state(coin, &key, false, None, None)?, Status::Unavailable);
    assert!(state(coin, &key, false, Some(&tx), None).is_err());
    assert!(state(&outputs[1], &key, true, None, None).is_err());
    Ok(())
}

#[test]
fn indexed_payouts_distinguish_confirmed_spends_from_missing_evidence() -> Result<()> {
    let round = recorded()?;
    let (prefix, outputs, tx) = payments(&round)?;
    let coin = &outputs[0];
    let parent = coin.point.txid;
    let mut index = indexed(&round.blocks)?;
    let view = index.verify(Network::Regtest, index.tip()?)?;
    let spends = view.confirmed_spends(parent)?;
    assert_eq!(spends.len(), outputs.len());
    let first = spends[&coin.point.vout];
    assert_eq!(first, view.inclusion(tx.compute_txid())?);
    let common = index.checkpoints()?[prefix.len()];
    index.rewind(common)?;
    let short = index.verify(Network::Regtest, common)?;
    assert!(short.confirmed_spends(parent)?.is_empty());
    assert!(short.inclusion(first.txid).is_err());
    let key = Backup::new(b"public sweep")?;
    let observation = Some((view.transaction(first.txid)?, first));
    assert_eq!(
        state(coin, &key, false, None, observation)?,
        Status::OtherConfirmed(first)
    );
    key.reopen()?.decide(b"sweep", |_| Ok(serialize(&tx)))?;
    assert_eq!(
        state(coin, &key, false, None, observation)?,
        Status::Confirmed(first)
    );
    assert!(state(coin, &key, true, None, observation).is_err());
    assert!(state(coin, &key, false, Some(&tx), observation).is_err());
    // Missing indexed history must never imply an available balance.
    assert_eq!(state(coin, &key, false, None, None)?, Status::Unavailable);
    Ok(())
}

#[test]
#[ignore = "requires stock bitcoind. uses only an existing public signature"]
fn payout_inventory_follows_confirmation_and_rollback() -> Result<()> {
    let round = recorded()?;
    let (funding, outputs, tx) = payments(&round)?;
    let node = RegtestNode::import(Engine::Stock, funding)?;
    let key = Backup::new(b"public sweep")?;
    key.reopen()?.decide(b"sweep", |_| Ok(serialize(&tx)))?;
    let id = tx.compute_txid();
    let net = Network::Regtest;
    let parent = outputs[0].point.txid;
    let mut index = indexed(&round.blocks)?;
    let original = index.verify(net, index.tip()?)?.inclusion(id)?;
    let old_block = index.checkpoints()?[original.height as usize];
    let lookup = |node: &RegtestNode, index: &Index| -> Result<Status> {
        let mut observed = vec![];
        let view = index.verify(net, node.chain_tip()?)?;
        let list = inspect(
            node,
            &view,
            &outputs,
            |coin, tip| {
                observed.push(coin.clone());
                node.unspent_at(coin, tip.hash)
            },
            [(outputs[0].clone(), key.clone())],
        )?;
        assert_eq!(observed, outputs);
        let encoded = glyphteck_delivery::local::encode(&list)?;
        let mut restored: Vec<Output> = glyphteck_delivery::local::decode(&encoded)?;
        assert_eq!(list, restored);
        ensure!(restored.len() == 1);
        Ok(restored.remove(0).status)
    };
    // Replace the original confirmation with an empty block at the same height.
    let common = node.chain_tip()?;
    index.rewind(common)?;
    assert_eq!(lookup(&node, &index)?, Status::Signed(id));
    ensure!(original.height > common.height);
    node.mine_empty(original.height - common.height)?;
    for height in common.height + 1..=original.height {
        index.append(&node.block(height)?)?;
    }
    let replacement = node.chain_tip()?;
    assert_eq!(replacement.height, old_block.height);
    assert_ne!(replacement.hash, old_block.hash);
    assert!(index.verify(net, old_block).is_err());
    assert_eq!(lookup(&node, &index)?, Status::Signed(id));

    // Reuse the very same signed transaction one block later.
    node.require_unspent(&outputs[0], replacement)?;
    node.admit(&tx, fee(&tx.output))?;
    assert!(node.require_unspent(&outputs[0], replacement).is_err());
    node.require_unspent(&outputs[1], replacement)?;
    assert_eq!(lookup(&node, &index)?, Status::InMempool(id));
    node.mine_empty(1)?;
    index.append(&node.block(node.height()?)?)?;
    let view = index.verify(net, node.chain_tip()?)?;
    let included = view.inclusion(id)?;
    assert!(
        node.require_unspent(&outputs[0], view.checkpoint())
            .is_err()
    );
    assert_eq!(included.height, original.height + 1);
    assert_eq!(included.confirmations, 1);
    assert_eq!(included.wtxid, original.wtxid);
    let spent = view.confirmed_spends(parent)?;
    assert_eq!(spent.len(), 1);
    assert_eq!(spent[&outputs[0].point.vout], included);
    assert_eq!(lookup(&node, &index)?, Status::Confirmed(included));
    node.check_rollback(node.height()?, |short| {
        assert!(lookup(short, &index).is_err());
        index.rewind(short.chain_tip()?)?;
        assert_eq!(lookup(short, &index)?, Status::InMempool(id));
        Ok(())
    })?;
    index.append(&node.block(node.height()?)?)?;
    assert_eq!(lookup(&node, &index)?, Status::Confirmed(included));
    // Both pending queries return nothing. Even then a new block between
    // reads must discard the result, including a missing output.
    let before = node.chain_tip()?;
    let error = node
        .with_pending(before, &[outputs[0].point], |_| {
            assert!(!node.unspent_at(&outputs[0], before.hash)?);
            node.mine_empty(1)
        })
        .unwrap_err();
    assert_eq!(error.to_string(), "chain tip changed during check");
    assert!(lookup(&node, &index).is_err());
    index.append(&node.block(node.height()?)?)?;
    let updated = index.verify(net, node.chain_tip()?)?.inclusion(id)?;
    assert_eq!(updated.confirmations, 2);
    assert_eq!(lookup(&node, &index)?, Status::Confirmed(updated));
    node.stop()
}
