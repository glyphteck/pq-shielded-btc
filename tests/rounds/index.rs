//! Read only public bitcoin data. No proof generation or private signer.
use super::*;
use crate::{StockRound, chain::Chain};
use glyphteck_delivery::local::{decode, encode};

fn recording(name: &str) -> Result<(Vec<Block>, Terms)> {
    let round = StockRound::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(format!("{name}.json")),
    )?;
    let blocks = Chain::decode(&round.blocks)?;
    let terms = Terms::from_blocks(&blocks)?;
    Ok((blocks, terms))
}

fn genesis() -> Checkpoint {
    Checkpoint {
        hash: genesis_block(Network::Regtest).block_hash(),
        height: 0,
    }
}

/// Public signet, an independently published transaction and a real block
/// with 463 transactions. Inclusion says nothing about its payment format.
#[test]
fn public_signet_inclusion_survives_export() -> Result<()> {
    let receipt: Index =
        serde_json::from_slice(include_bytes!("../../fixtures/signet-inclusion.json"))?;
    let checkpoint = Checkpoint {
        height: 335_323,
        hash: "000000077a8c785224e47c6817f7c99efaf2d77a57edd87543043c4ac93af953".parse()?,
    };
    let id: Txid = "c5437cdf8742d45b836bdd9d5f02b8f6ba0e637f3cb5791905f02b28b0e37eff".parse()?;
    let network = Network::Signet;
    assert!(receipt.watch.is_empty());
    assert!(receipt.verify(Network::Regtest, checkpoint).is_err());
    let verified = receipt.verify(network, checkpoint)?;
    let included = verified.inclusion(id)?;
    assert_eq!(included.height, checkpoint.height);
    assert_eq!(included.position, 432);
    assert_eq!(included.confirmations, 1);
    assert_eq!(
        included.wtxid,
        "98dbd8bfa4aca9d7a9fb43b352fa9cbd7431d914a6f6b19f8033b45c7dfa7e6f".parse::<Wtxid>()?
    );
    assert_eq!(verified.transaction(id)?.vsize(), 825);
    assert!(verified.payment(id).is_err());
    assert!(verified.payment_package(id).is_err());
    let exported = receipt.inclusion(network, checkpoint, id)?;
    assert_eq!(
        serde_json::to_vec(&receipt)?,
        serde_json::to_vec(&exported)?
    );
    Ok(())
}

#[test]
fn the_wallet_checks_confirmed_deposits_in_chain_order() -> Result<()> {
    let (mut blocks, terms) = recording("regtest")?;
    blocks.truncate(terms.ready() as usize);
    let chain = Chain::from_blocks(blocks, terms)?;
    let proof = FundingProof::regtest(&chain)?;
    let mut restored: FundingProof = decode(&encode(&proof)?)?;
    let opening = chain.deposits()?;
    restored.deposits.reverse();
    let verified = restored.opening()?;
    assert_eq!(verified.coins, opening.coins);
    assert_eq!(verified.ledger.tree().root(), opening.ledger.tree().root());
    assert_eq!(verified.ledger.balance(), opening.ledger.balance());
    for id in &restored.deposits {
        let view = restored
            .index
            .verify(restored.network, restored.checkpoint)?;
        let tx = view.transaction(*id)?;
        let data = glyphteck_regtest::read_data(tx)?;
        assert_eq!(view.matching_deposit(&tx.output[0], data)?, *id);
        assert!(view.matching_deposit(&tx.output[1], data).is_err());
        assert!(view.matching_deposit(&tx.output[0], &[]).is_err());
    }
    restored.terms.layout = crate::witness::Layout::p2wsh(terms.layout.pieces() + 1);
    assert!(restored.opening().is_err());
    restored.terms = terms;
    restored.checkpoint.height -= 1;
    assert!(restored.opening().is_err());
    restored.checkpoint = proof.checkpoint;
    restored.deposits[0] = restored.deposits[1];
    assert!(restored.opening().is_err());
    Ok(())
}

#[test]
fn a_rewind_removes_inclusion_and_disconnected_history_is_rejected() -> Result<()> {
    let (blocks, terms) = recording("regtest")?;
    let network = Network::Regtest;
    let id = blocks[terms.published() as usize].txdata[1].compute_txid();
    let ordinary = blocks.last().unwrap().txdata[1].compute_txid();
    assert!(Index::new(Network::Bitcoin, genesis(), []).is_err());
    assert!(Index::new(Network::Signet, genesis(), []).is_err());
    let mut index = Index::new(network, genesis(), [ordinary])?;
    assert!(index.append(&blocks[1]).is_err());
    for block in &blocks {
        index.append(block)?;
    }
    let tip = index.tip()?;
    assert!(index.verify(Network::Signet, tip).is_err());
    let mut client: Index = serde_json::from_slice(&serde_json::to_vec(&index)?)?;
    let verified = client.verify(network, tip)?;
    assert_eq!(verified.settlements().collect::<Vec<_>>(), vec![id]);
    assert_eq!(verified.inclusion(id)?.height, terms.settled());
    assert_eq!(verified.inclusion(ordinary)?.confirmations, 1);
    let proof = index.inclusion(network, tip, id)?;
    assert!(proof.watch.is_empty());
    let included = proof.verify(network, tip)?;
    assert_eq!(included.transaction(id)?, verified.transaction(id)?);
    assert!(included.transaction(ordinary).is_err());
    assert!(included.payment(id).is_err());
    let chain = client.checkpoints()?;
    let common = chain[terms.published() as usize];
    assert!(
        client
            .rewind(Checkpoint {
                height: common.height,
                hash: tip.hash
            })
            .is_err()
    );
    client.rewind(common)?;
    assert!(client.verify(network, tip).is_err());
    let before = client.verify(network, common)?;
    assert!(before.inclusion(id).is_err());
    assert!(before.transaction(ordinary).is_err());
    assert!(before.settlements().next().is_none());
    for block in &blocks[common.height as usize..] {
        client.append(block)?;
    }
    assert_eq!(client.checkpoints()?, chain);
    assert_eq!(
        client.verify(network, tip)?.inclusion(id)?.wtxid,
        verified.inclusion(id)?.wtxid
    );
    client.blocks.swap(0, 1);
    assert!(client.verify(network, tip).is_err());
    Ok(())
}

#[test]
fn an_included_payout_needs_the_complete_payment_history() -> Result<()> {
    for &(name, plan, groups) in crate::recordings::RECORDINGS {
        inspect_receipt(name, plan, groups).with_context(|| format!("receipt for {name}"))?;
    }
    Ok(())
}

fn inspect_receipt(name: &str, directory: &str, withdrawals: &[usize]) -> Result<()> {
    let (blocks, terms) = recording(name)?;
    let plan = crate::Plan::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/rounds")
            .join(directory),
    )?;
    assert_eq!(terms, plan.terms()?);
    let mut index = Index::new(Network::Regtest, genesis(), [])?;
    for block in &blocks {
        index.append(block)?;
    }
    let tip = index.tip()?;
    let view = index.verify(Network::Regtest, tip)?;
    let id = view.settlements().next().context("missing payment")?;
    let receipt = index.receipt(Network::Regtest, tip, id)?;
    assert!(receipt.watch.is_empty());
    assert!(receipt.before.height > 0);
    assert!(serde_json::to_vec(&receipt)?.len() < serde_json::to_vec(&index)?.len());
    let compact = receipt.verify(Network::Regtest, tip)?;
    let history = compact.payment(id)?;
    assert_eq!(history.settlement.txid, id);
    // These recordings use the standard grouping. No later spend or
    // unrelated transaction from the full index belongs in the export.
    let package = compact.payment_package(id)?;
    assert_eq!(package.settlement, *view.transaction(id)?);
    let expected = blocks[terms.ready() as usize..terms.published() as usize]
        .iter()
        .flat_map(|b| b.txdata.iter().skip(1).cloned())
        .collect::<Vec<_>>();
    assert_eq!(package.publication, expected);
    assert_eq!(package.raw(), view.payment_package(id)?.raw());
    compact.check_package(&package.settlement, &package.publication)?;
    // The index discovers collections without a watch list. A payment
    // receipt needs no information about later use of those payouts.
    let spends = view.confirmed_spends(id)?;
    assert_eq!(spends.len(), terms.exits);
    for payout in &history.payouts {
        let location = spends[&payout.point.vout];
        let tx = view.transaction(location.txid)?;
        assert_eq!(tx.input[0].previous_output, payout.point);
        assert_eq!(tx.compute_wtxid(), location.wtxid);
    }
    assert!(compact.confirmed_spends(id)?.is_empty());
    // Every data witness in this recording arrived before the payout.
    // Neither later collections nor service spends extend the history.
    assert_eq!(history.completion, history.settlement);
    assert_eq!(
        history.completion.confirmations,
        tip.height - terms.settled() + 1
    );
    let depth = history.completion.confirmations;
    history.require_confirmations(depth.try_into()?)?;
    assert!(
        history
            .require_confirmations((depth + 1).try_into()?)
            .is_err()
    );
    assert_eq!(history.settlement.wtxid, view.inclusion(id)?.wtxid);
    assert_eq!(history.payouts.len(), terms.exits);
    let public = Chain::from_blocks(blocks, terms)?.settled()?;
    assert_eq!(history.groups, public.settlement.groups);
    assert_eq!(history.groups.deposits, [terms.funders]);
    assert_eq!(
        history.groups.transfers,
        plan.windows.iter().map(|&n| vec![n]).collect::<Vec<_>>()
    );
    assert_eq!(history.groups.withdrawals, withdrawals);
    history.groups.check(plan.minimum_groups)?;
    let settlement = compact.transaction(id)?;
    assert_eq!(history.publisher.len(), terms.service_outputs());
    for (service, input) in history.publisher.iter().zip(&settlement.input) {
        let parent = compact.transaction(input.previous_output.txid)?;
        assert_eq!(service, &Coin::at(parent, 1)?);
        assert_eq!(service.sats(), settlement::SERVICE);
        assert!(!history.payouts.contains(service));
    }
    assert_eq!(history.ledger.balance(), 0);
    assert_eq!(history.ledger.spent_count(), history.ledger.notes().len());
    assert_eq!(history.transcript_bytes, terms.capacity());
    for height in [terms.base() + 1, terms.ready() + 1, terms.published()] {
        let slot = height as usize - 1;
        let omitted = index.blocks[slot].included.take().unwrap();
        let incomplete = index.verify(Network::Regtest, tip)?;
        assert!(incomplete.inclusion(id).is_ok());
        assert!(incomplete.payment(id).is_err());
        assert!(incomplete.payment_package(id).is_err());
        index.blocks[slot].included = Some(omitted);
    }
    Ok(())
}

#[test]
fn script_scan_checks_both_checkpoints_and_keeps_the_watch_list_local() -> Result<()> {
    use crate::memo::recovery::Backup;
    use bitcoin::{
        OutPoint, ScriptBuf,
        bip158::{BlockFilter, Error, FilterHeader},
        hashes::Hash as _,
    };
    use discovery::{Fetch, History, Point, Scan};
    use std::num::NonZeroUsize;
    let (blocks, terms) = recording("regtest")?;
    let network = Network::Regtest;
    let origin = genesis_block(network);
    let before = Point {
        chain: genesis(),
        filter: BlockFilter::new_script_filter(&origin, |p| {
            Err::<ScriptBuf, _>(Error::UtxoMissing(*p))
        })?
        .filter_header(&FilterHeader::all_zeros()),
    };
    let target = &blocks[terms.published() as usize].txdata[1];
    let script = target.output[0].script_pubkey.clone();
    let point = OutPoint {
        txid: target.compute_txid(),
        vout: 0,
    };
    let mut outputs = BTreeMap::<OutPoint, ScriptBuf>::new();
    let mut frames = vec![];
    let mut tip = before;
    let mut checkpoints = vec![before];
    for block in &blocks {
        for tx in &block.txdata {
            for (vout, out) in tx.output.iter().enumerate() {
                outputs.insert(
                    OutPoint {
                        txid: tx.compute_txid(),
                        vout: vout as u32,
                    },
                    out.script_pubkey.clone(),
                );
            }
        }
        let filter = BlockFilter::new_script_filter(block, |p| {
            outputs.get(p).cloned().ok_or(Error::UtxoMissing(*p))
        })?;
        tip.chain.height += 1;
        tip.chain.hash = block.block_hash();
        tip.filter = filter.filter_header(&tip.filter);
        frames.push((block.header, filter));
        checkpoints.push(tip);
    }
    let width = Fetch::Pages(NonZeroUsize::MIN);
    let open = || History::new(network, before, [script.clone()]);
    assert!(
        History::new(
            network,
            before,
            [target.output.last().unwrap().script_pubkey.clone()]
        )
        .is_err()
    );
    let mut exact = open()?;
    let mut padded = open()?;
    let mut full = open()?;
    let mut no_match = History::new(
        network,
        before,
        [crate::pqsb::pay([0; 32], 0).script_pubkey],
    )?;
    let focused = exact.scan(tip, &frames, width)?;
    let cover = padded.scan(tip, &frames, Fetch::Pages(NonZeroUsize::new(8).unwrap()))?;
    let all = full.scan(tip, &frames, Fetch::All)?;
    let no_receipts = no_match.scan(tip, &frames, Fetch::All)?;
    assert!(all.requests().eq(no_receipts.requests()));
    let requested = |scan: &Scan<'_>| scan.requests().map(|p| p.height).collect::<BTreeSet<_>>();
    assert!(requested(&focused).is_subset(&requested(&cover)));
    assert_eq!(requested(&all).len(), blocks.len());

    let mut failed = open()?;
    let fresh = failed.export_secret()?;
    assert!(
        failed
            .scan(tip, &frames, width)?
            .read(|_| Ok(blocks[0].clone()))
            .is_err()
    );
    // A late interruption discards even an already observed payout.
    let mut saw_payout = false;
    assert!(
        failed
            .scan(tip, &frames, Fetch::All)?
            .read(|p| {
                if p == tip.chain {
                    anyhow::bail!("disconnect after match");
                }
                saw_payout |= p.height == terms.settled();
                Ok(blocks[p.height as usize - 1].clone())
            })
            .is_err()
    );
    assert!(saw_payout);
    assert_eq!(fresh.as_slice(), failed.export_secret()?.as_slice());
    assert!(failed.outputs().is_empty() && failed.spends().is_empty());

    let read = |scan: Scan<'_>| scan.read(|p| Ok(blocks[p.height as usize - 1].clone()));
    read(no_receipts)?;
    assert!(no_match.outputs().is_empty() && no_match.spends().is_empty());
    read(focused)?;
    read(cover)?;
    read(all)?;
    assert!(exact.index().watch.is_empty());
    assert_eq!(exact.outputs(), full.outputs());
    assert_eq!(exact.spends(), full.spends());
    assert_eq!(exact.spends(), padded.spends());
    assert!(exact.spends().contains_key(&point));
    let payout = exact.index().verify(network, tip.chain)?;
    assert_eq!(payout.transaction(point.txid)?, target);
    assert!(payout.payment(point.txid).is_err());
    // Restart immediately after the payout and discover its later spend.
    let mut first = open()?;
    let height = terms.settled() as usize;
    let middle = checkpoints[height];
    read(first.scan(middle, &frames[..height], width)?)?;
    assert!(first.outputs().contains_key(&point) && first.spends().is_empty());
    let backup = Backup::new(&first.export_secret()?)?;
    drop(first);
    let restore =
        |at: Point, script: ScriptBuf| History::restore(&backup, network, before, at, [script]);
    assert!(restore(tip, script.clone()).is_err());
    assert!(restore(middle, target.output[1].script_pubkey.clone()).is_err());
    let mut both = restore(middle, script.clone())?;
    let finish = both.scan(tip, &frames[height..], width)?;
    assert!(finish.requests().all(|c| c.height > middle.chain.height));
    assert!(finish.read(|_| anyhow::bail!("disconnected")).is_err());
    assert!(both.spends().is_empty());
    assert!(both.outputs().contains_key(&point));
    read(both.scan(tip, &frames[height..], width)?)?;
    assert_eq!(both.spends(), exact.spends());
    assert_eq!(both.outputs(), exact.outputs());
    assert_eq!(encode(both.index())?, encode(exact.index())?);
    assert!(
        both.rewind(Point {
            filter: tip.filter,
            ..middle
        })
        .is_err()
    );
    assert!(
        both.rewind(Point {
            chain: before.chain,
            ..middle
        })
        .is_err()
    );
    let mut detached = both.rewind(middle)?;
    assert!(detached.spends().is_empty());
    assert_eq!(
        detached.outputs(),
        restore(middle, script.clone())?.outputs()
    );
    read(detached.scan(tip, &frames[height..], width)?)?;
    assert_eq!(detached.spends(), exact.spends());
    let empty = detached.rewind(before)?;
    assert!(empty.outputs().is_empty() && empty.spends().is_empty());
    let mut altered = frames.clone();
    altered[0].1.content.push(1);
    assert!(failed.scan(tip, &altered, width).is_err());
    altered = frames;
    altered.swap(0, 1);
    assert!(failed.scan(tip, &altered, width).is_err());
    Ok(())
}
