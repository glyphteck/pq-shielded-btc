//! Reconstruct wallet-selected paths from a public split. No private
//! key, proof generation or replacement transaction is needed.
use super::*;
use crate::{
    chain::Chain,
    channel::{Policy, exit::Step, tests::Branches},
};
use glyphteck_regtest::{Engine, round};
use std::{path::Path, time::Instant};

fn recording(name: &str, groups: usize) -> Result<(Branches, Vec<Route>)> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(format!("{name}.json"));
    let blocks: Branches = round::read(&file)?;
    let funding = Chain::decode(&blocks.funding)?;
    let closing = Chain::decode(&blocks.collected)?;
    let mut splits = closing.iter().flat_map(|b| b.txdata.iter().skip(1));
    let root = splits.next().context("missing split")?;
    let sources = root
        .input
        .iter()
        .map(|input| {
            let out = input.previous_output;
            let tx = funding
                .iter()
                .flat_map(|b| &b.txdata)
                .find(|tx| tx.compute_txid() == out.txid)
                .context("unknown funding")?;
            Coin::at(tx, out.vout as usize)
        })
        .collect::<Result<Vec<_>>>()?;
    let debit = |tx: &Transaction, value: u64| Step {
        tx: tx.clone(),
        fee: value - tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>(),
    };
    let mut routes = vec![];
    let leaves = if groups == 0 {
        vec![root]
    } else {
        let children: Vec<_> = splits.take(groups).collect();
        assert_eq!(children.len(), groups);
        children
    };
    for leaf in leaves {
        for (vout, output) in leaf.output.iter().enumerate() {
            if !output.script_pubkey.is_p2wsh() {
                continue;
            }
            let mut steps = vec![debit(root, sources.iter().map(Coin::sats).sum())];
            if groups != 0 {
                let group = Coin::at(root, leaf.input[0].previous_output.vout as usize)?;
                steps.push(debit(leaf, group.sats()));
            }
            routes.push(Route {
                sources: sources.clone(),
                refund_blocks: u16::try_from(blocks.expired.len())?,
                policy: Policy {
                    confirmations: 1,
                    claim_blocks: 3,
                },
                steps,
                payout: Coin::at(leaf, vout)?,
            });
        }
    }
    Ok((blocks, routes))
}

fn export(route: &Route) -> Result<(Ticket, Vec<u8>)> {
    let bytes = glyphteck_delivery::local::encode(route)?;
    Ok((Ticket(Ticket::digest(&bytes)), bytes))
}

#[test]
fn review_saved_paths_without_a_node_or_wallet_secrets() -> Result<()> {
    for (name, groups, payouts, fee) in [
        ("channel", 0, 2, 494),
        ("split-flat", 0, 9, 1392),
        ("split-anchored", 3, 9, 1428),
        ("shared", 2, 8, 5196),
        ("equal", 2, 8, 5196),
    ] {
        let (_, routes) = recording(name, groups)?;
        assert_eq!(routes.len(), payouts, "{name}");
        for route in routes {
            let (ticket, bytes) = export(&route)?;
            let wanted = &route.payout.output;
            let review = ticket.review(&bytes, &route.sources, wanted)?;
            assert_eq!(review.payout, route.payout);
            assert_eq!(review.refund_blocks, route.refund_blocks);
            assert_eq!(review.transactions, route.steps.len());
            assert_eq!(
                review.vbytes,
                route.steps.iter().map(|s| s.tx.vsize()).sum::<usize>()
            );
            assert_eq!(review.fee_sats, fee);
            let mut other = wanted.clone();
            other.value += bitcoin::Amount::from_sat(1);
            assert!(ticket.review(&bytes, &route.sources, &other).is_err());
            assert!(ticket.review(&bytes, &route.sources[1..], wanted).is_err());
        }
    }
    Ok(())
}

#[test]
fn approval_alone_does_not_validate_the_spends() -> Result<()> {
    let (_, mut routes) = recording("equal", 2)?;
    let mut route = routes.remove(0);
    let reject = |candidate: &Route| -> Result<()> {
        // Exercise template and signature checks independently of the
        // authenticated digest. No private keys or new signatures.
        let (ticket, bytes) = export(candidate)?;
        assert!(
            ticket
                .review(&bytes, &candidate.sources, &candidate.payout.output)
                .is_err()
        );
        Ok(())
    };
    route.refund_blocks += 1;
    reject(&route)?;
    route.refund_blocks -= 1;
    for i in 0..route.steps.len() {
        let original = route.steps[i].tx.input[0].witness.clone();
        let mut stack = original.to_vec();
        stack.swap(0, 1);
        route.steps[i].tx.input[0].witness = bitcoin::Witness::from_slice(&stack);
        reject(&route)?;
        route.steps[i].tx.input[0].witness = original;
    }
    // Keep all fees and outpoints consistent with the supplied
    // funding amounts. The signatures still bind the original amounts.
    route.sources[0].output.value += bitcoin::Amount::from_sat(1);
    route.sources[1].output.value -= bitcoin::Amount::from_sat(1);
    reject(&route)?;
    Ok(())
}

fn waiting(routes: Vec<Route>, blocks: u32) -> Vec<(Route, Exit)> {
    routes
        .into_iter()
        .map(|route| {
            let exit = Exit {
                payout: route.payout.clone(),
                confirmed: None,
                blocks_before_refund: Some(blocks),
                in_mempool: 0,
                pending: route.steps.iter().map(|s| (s.tx.clone(), s.fee)).collect(),
            };
            (route, exit)
        })
        .collect()
}

#[test]
fn price_a_fee_increase_once_before_committing_a_fee_coin() -> Result<()> {
    // Model two independent roots. The same block, fee and coin details
    // will still need a fresh check before relay.
    let mut paths = waiting(recording("split-anchored", 3)?.1, 23);
    let partial = ExitPlan::combine(&paths[..1])?;
    assert_eq!(partial.deadlines[0].selected_sats, 20_000);
    paths.extend(waiting(recording("equal", 2)?.1, 16));
    let plan = ExitPlan::combine(&paths)?;
    assert_eq!(plan.deadlines.len(), 2);
    assert_eq!(plan.blocks_before_refund(), Some(16));
    let first = &plan.deadlines[0];
    assert_eq!(first.blocks_before_refund, 16);
    assert!(first.reserve(5)?.is_none());
    let group = &plan.deadlines[1];
    assert_eq!(group.selected_sats, 180_000);
    assert_eq!(group.blocks_before_refund, 23);
    assert!(!group.in_mempool);
    assert_eq!((group.root.vsize(), group.fee_sats), (448, 902));
    let bid = group.reserve(5)?.expect("recorded anchor");
    assert_eq!(bid, partial.deadlines[0].reserve(5)?.unwrap());
    assert_eq!((bid.child_vbytes, bid.child_fee_sats), (164, 2_158));
    assert_eq!((bid.sponsor_sats, bid.min_input_sats), (1_918, 2_248));
    assert_eq!(group.reserve(10)?.unwrap().sponsor_sats, 4_978);
    assert!(group.reserve(2).is_err());
    assert!(group.reserve(u64::MAX).is_err());
    Ok(())
}

#[test]
fn confirmation_removes_only_the_deadline_for_that_root() -> Result<()> {
    // The first root to expire is listed last. Newer claims still need
    // their own fee reserve even after the urgent root has confirmed.
    let mut paths = waiting(recording("split-anchored", 3)?.1, 23);
    let second = paths.len();
    paths.extend(waiting(recording("equal", 2)?.1, 16));
    let open = ExitPlan::combine(&paths)?;
    assert_eq!(open.pending[0].0, paths[second].0.steps[0].tx);
    assert_eq!(open.pending[1].0, paths[0].0.steps[0].tx);
    let reserve = open.deadlines[1].reserve(5)?.expect("anchored root");
    for (_, exit) in &mut paths[second..] {
        exit.pending.remove(0);
        exit.in_mempool = 1;
    }
    let seen = ExitPlan::combine(&paths)?;
    assert_eq!(seen.in_mempool, 1);
    assert_eq!(seen.deadlines.len(), 2);
    assert!(seen.deadlines[0].in_mempool);
    assert_eq!(seen.unconfirmed_fee_sats, open.unconfirmed_fee_sats);
    for (_, exit) in &mut paths[second..] {
        exit.in_mempool = 0;
        exit.blocks_before_refund = None;
    }
    for (_, exit) in &mut paths[..second] {
        exit.blocks_before_refund = Some(22);
    }
    let mined = ExitPlan::combine(&paths)?;
    assert_eq!(mined.deadlines.len(), 1);
    assert_eq!(mined.blocks_before_refund(), Some(22));
    assert_eq!(mined.deadlines[0].reserve(5)?, Some(reserve));
    assert_eq!(
        mined.unconfirmed_fee_sats + open.pending[0].1,
        open.unconfirmed_fee_sats
    );
    assert_eq!(mined.pending, seen.pending);
    Ok(())
}

#[test]
fn one_fee_per_shared_ancestor_and_one_deadline_per_root() -> Result<()> {
    let mut paths = waiting(recording("equal", 2)?.1, 16);
    let one = ExitPlan::combine(&paths[..1])?;
    let same = ExitPlan::combine(&paths[..4])?;
    assert_eq!(one.pending, same.pending);
    assert_eq!(one.unconfirmed_fee_sats, 5196);
    let all = ExitPlan::combine(&paths)?;
    assert_eq!(all.pending.len(), 3);
    assert_eq!(all.unconfirmed_fee_sats, 5862);
    paths.reverse();
    assert_eq!(all.pending, ExitPlan::combine(&paths)?.pending);

    // Same txid with different witness bytes, views of a shared
    // transaction that disagree, and conflicting spends all fail.
    paths[0].1.blocks_before_refund = Some(15);
    assert!(ExitPlan::combine(&paths).is_err());
    paths[0].1.blocks_before_refund = Some(16);
    paths[0].0.steps[0].tx.input[0].witness.clear();
    assert!(ExitPlan::combine(&paths).is_err());
    paths[0].0.steps[0].tx.output[0].value = bitcoin::Amount::ZERO;
    assert!(ExitPlan::combine(&paths).is_err());
    Ok(())
}

#[test]
#[ignore = "requires stock bitcoind on PATH, public recording only"]
fn selected_exits_follow_the_mempool_and_then_the_confirmed_branch() -> Result<()> {
    let (blocks, routes) = recording("equal", 2)?;
    let node = RegtestNode::import(Engine::Stock, &blocks.funding)?;
    // At the same funded tip a bare outpoint needs history to distinguish
    // missing from spent. Its signed path identifies the live inputs.
    let tip = node.tip()?;
    let first = &routes[0];
    let scans = node.history_scans();
    let posts = node.rpc_posts();
    let start = Instant::now();
    let state = OutputState::read(&node, &first.payout)?;
    let history_time = start.elapsed();
    let history_posts = node.rpc_posts() - posts;
    let history_scans = node.history_scans() - scans;
    assert_eq!(state, None);
    assert_eq!(history_scans, 1);

    let scans = node.history_scans();
    let saved = routes
        .iter()
        .map(|route| route.ticket(&node))
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(node.history_scans(), scans);
    let (ticket, bytes) = &saved[0];
    let posts = node.rpc_posts();
    let start = Instant::now();
    let exit = ticket.inspect(&node, bytes)?;
    let route_time = start.elapsed();
    let route_posts = node.rpc_posts() - posts;
    let route_scans = node.history_scans() - scans;
    assert_eq!(route_scans, 0);
    assert_eq!(node.tip()?, tip);
    assert_eq!(exit.payout, first.payout);
    assert_eq!(exit.confirmed, None);
    assert_eq!(exit.in_mempool, 0);
    assert_eq!(exit.pending.len(), first.steps.len());
    for ((tx, fee), step) in exit.pending.iter().zip(&first.steps) {
        assert_eq!(tx, &step.tx);
        assert_eq!(*fee, step.fee);
    }
    println!(
        "bare payout {history_time:?} ({history_posts} posts, {history_scans} scans)   \
         signed path {route_time:?} ({route_posts} posts, {route_scans} scans)"
    );
    let selected = saved
        .iter()
        .map(|(ticket, bytes)| (*ticket, bytes.as_slice()))
        .collect::<Vec<_>>();
    let inspect = |which: &[(Ticket, &[u8])]| ExitPlan::inspect(&node, which);
    assert!(inspect(&[]).is_err());
    assert!(inspect(&[selected[0], selected[0]]).is_err());
    let mut mismatch = selected.clone();
    mismatch[7].0 = selected[0].0;
    assert!(ExitPlan::relay(&node, &mismatch).is_err());
    let original = inspect(&selected)?;
    assert_eq!(original.blocks_before_refund(), Some(16));
    assert_eq!(original.pending.len(), 3);
    assert_eq!(original.unconfirmed_fee_sats, 5862);
    assert_eq!(
        original.unconfirmed_vbytes,
        original
            .pending
            .iter()
            .map(|(tx, _)| tx.vsize())
            .sum::<usize>()
    );

    let subset = ExitPlan::relay(&node, &selected[..4])?;
    assert_eq!(subset.in_mempool, 2);
    assert_eq!(subset.deadlines.len(), 1);
    assert!(subset.deadlines[0].in_mempool);
    assert!(subset.pending.is_empty());
    let left = inspect(&selected)?;
    assert_eq!((left.in_mempool, left.pending.len()), (2, 1));
    assert_eq!(left.unconfirmed_fee_sats, original.unconfirmed_fee_sats);
    let all = ExitPlan::relay(&node, &selected)?;
    assert_eq!(all.in_mempool, 3);
    assert!(all.pending.is_empty());
    assert_eq!(ExitPlan::relay(&node, &selected)?.in_mempool, 3);
    // The recorded first block confirms the root and the first child
    // together. Only the second group still needs a transaction.
    node.submit_block(&blocks.collected[0])?;
    let partial = inspect(&selected)?;
    assert_eq!(partial.blocks_before_refund(), None);
    assert!(partial.deadlines.is_empty());
    assert_eq!(
        partial
            .payouts
            .iter()
            .filter(|(_, state)| state.is_some())
            .count(),
        4
    );
    assert_eq!(partial.unconfirmed_fee_sats, 666);
    assert_eq!(partial.in_mempool, 1);
    for raw in &blocks.collected[1..] {
        node.submit_block(raw)?;
    }
    let done = inspect(&selected)?;
    assert_eq!((done.unconfirmed_fee_sats, done.unconfirmed_vbytes), (0, 0));
    assert!(done.pending.is_empty() && done.in_mempool == 0);
    assert!(
        done.payouts
            .iter()
            .all(|(_, state)| matches!(state, Some(OutputState::Available { .. })))
    );
    node.check_rollback(blocks.funding.len() as u32 + 1, |short| {
        let back = ExitPlan::inspect(short, &selected)?;
        assert_eq!(back.blocks_before_refund(), Some(16));
        assert_eq!(back.unconfirmed_fee_sats, original.unconfirmed_fee_sats);
        assert_eq!(back.in_mempool + back.pending.len(), 3);
        Ok(())
    })?;
    println!(
        "8 selected paths, {} unique transactions, {} vB, {} sats, {} sats left after first block",
        original.pending.len(),
        original.unconfirmed_vbytes,
        original.unconfirmed_fee_sats,
        partial.unconfirmed_fee_sats
    );
    node.stop()
}
