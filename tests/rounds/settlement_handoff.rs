//! The public recording supplies an already signed transaction. These tests
//! exercise storage and binding without signing or proving. Only explicitly
//! selected regtest exercises start a node.
use super::*;
use crate::{StockRound, plan::Terms};

pub(super) fn recorded() -> Result<(Distribution, Chain, FundingProof, Transaction)> {
    recorded_round("regtest")
}

fn recorded_round(name: &str) -> Result<(Distribution, Chain, FundingProof, Transaction)> {
    let round = StockRound::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(format!("{name}.json")),
    )?;
    let mut blocks = Chain::decode(&round.blocks)?;
    let terms = Terms::from_blocks(&blocks)?;
    let tx = blocks[terms.published() as usize].txdata[1].clone();
    blocks.truncate(terms.published() as usize);
    let chain = Chain::from_blocks(blocks, terms)?;
    ensure!(
        chain.settled().is_err(),
        "unexpected payout before confirmation"
    );
    let (_, carriers) = chain.publication()?;
    let funding = Chain::from_blocks(
        Chain::decode(&chain.blocks[..terms.ready() as usize])?,
        terms,
    )?;
    let proof = FundingProof::regtest(&funding)?;
    Ok((
        Distribution {
            coins: carriers.coins,
            outputs: tx.output.clone(),
            publication: chain.publication_prefix()?.to_vec(),
        },
        chain,
        proof,
        tx,
    ))
}

#[test]
fn signed_settlement_survives_reopen_without_new_signatures() -> Result<()> {
    let (plan, chain, proof, tx) = recorded()?;
    let seed = Backup::new(b"disposable settlement recipient")?;
    assert!(recover_settlement(&seed, &chain.blocks).is_err());
    let id = plan.retain(&seed, &proof, &tx)?;
    assert_eq!(id, tx.compute_wtxid());
    assert_eq!(plan.retain(&seed, &proof, &tx)?, id);
    assert_eq!(recover_settlement(&seed, &chain.blocks)?.settlement, tx);
    assert!(recover_settlement(&Backup::new(b"unrelated wallet")?, &chain.blocks).is_err());
    Ok(())
}

#[test]
fn only_the_approved_distribution_and_original_witnesses_can_return() -> Result<()> {
    let (mut plan, chain, proof, tx) = recorded()?;
    let seed = Backup::new(b"disposable settlement participant")?;
    let mut incomplete = tx.clone();
    incomplete.input.pop();
    assert!(plan.retain(&seed, &proof, &incomplete).is_err());
    let mut redirected = tx.clone();
    redirected.output.swap(0, 1);
    assert!(plan.retain(&seed, &proof, &redirected).is_err());
    assert!(recover_settlement(&seed, &chain.blocks).is_err());

    plan.retain(&seed, &proof, &tx)?;
    let mut changed = tx.clone();
    let witness = &mut changed.input[0].witness;
    let mut items = witness.to_vec();
    items[0][0] ^= 1;
    *witness = bitcoin::Witness::from_slice(&items);
    assert_eq!(changed.compute_txid(), tx.compute_txid());
    assert_ne!(changed.compute_wtxid(), tx.compute_wtxid());
    assert!(plan.retain(&seed, &proof, &changed).is_err());

    plan.coins.swap(0, 1);
    assert!(plan.retain(&seed, &proof, &tx).is_err());
    plan.coins.swap(0, 1);
    plan.outputs.swap(0, 1);
    assert!(plan.retain(&seed, &proof, &tx).is_err());
    plan.outputs.swap(0, 1);
    assert_eq!(recover_settlement(&seed, &chain.blocks)?.settlement, tx);
    Ok(())
}

#[test]
fn a_holder_restores_only_the_missing_signed_ancestors() -> Result<()> {
    let (plan, chain, proof, tx) = recorded()?;
    let seed = Backup::new(b"disposable holder")?;
    let first = chain.terms.ready() as usize;
    let published = chain.publication_prefix()?;
    plan.retain(&seed, &proof, &tx)?;
    for n in [
        0,
        1,
        published.len() / 2,
        published.len() - 1,
        published.len(),
    ] {
        let suffix = recover_settlement(&seed, &chain.blocks[..first + n])?;
        assert_eq!(suffix.publication, &published[n..]);
        assert_eq!(suffix.settlement, tx);
    }
    assert!(recover_settlement(&seed, &chain.blocks[..first - 1]).is_err());
    let round = StockRound::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/regtest.json"
    ))?;
    assert!(recover_settlement(&seed, &round.blocks).is_err());
    let mut wrong = chain.blocks.clone();
    wrong.swap(first, first + 1);
    assert!(recover_settlement(&seed, &wrong).is_err());
    let mut saved = Saved {
        terms: chain.terms,
        network: bitcoin::Network::Regtest,
        publication: published.to_vec(),
        settlement: tx,
    };
    saved.publication.swap(0, 1);
    assert!(saved.check(&chain).is_err());
    Ok(())
}

#[test]
fn exported_transactions_need_no_wallet_to_check_the_original_agreement() -> Result<()> {
    let (approved, chain, funding, tx) = recorded()?;
    let raw = {
        let seed = Backup::new(b"offsite recovery")?;
        approved.retain(&seed, &funding, &tx)?;
        complete(&seed, funding.network)?.raw()
    };
    assert_eq!(raw.len(), chain.terms.publications() + 1);
    let restored = PendingSettlement::decode(raw.clone())?;
    assert_eq!(restored.raw(), raw);
    assert_eq!(restored.settlement, tx);
    assert_eq!(restored.publication, approved.publication);
    let view = funding.index.verify(funding.network, funding.checkpoint)?;
    view.check_package(&restored.settlement, &restored.publication)?;
    assert!(PendingSettlement::decode(vec![]).is_err());
    assert!(PendingSettlement::decode(vec![String::from("xx")]).is_err());
    assert!(PendingSettlement::decode(raw[..raw.len() - 1].to_vec()).is_err());
    let incomplete = PendingSettlement::decode(raw[1..].to_vec())?;
    assert!(
        view.check_package(&incomplete.settlement, &incomplete.publication)
            .is_err()
    );
    Ok(())
}

/// Every outstanding transaction must appear exactly once. The node
/// may need confirmations between the two sets, but no bytes can change.
fn same_work(plan: &crate::joint::RelayPlan, expected: &[Transaction]) {
    let mut actual = plan.now.iter().chain(&plan.deferred).collect::<Vec<_>>();
    let mut wanted = expected.iter().collect::<Vec<_>>();
    actual.sort_by_key(|t| t.compute_wtxid());
    wanted.sort_by_key(|t| t.compute_wtxid());
    assert_eq!(actual, wanted);
}

#[test]
#[ignore = "requires stock bitcoind. no proof generation or signing"]
fn stock_core_dry_runs_packages_before_a_holder_relays_them() -> Result<()> {
    use glyphteck_regtest::{Engine, RegtestNode};
    let (plan, chain, funding, tx) = recorded()?;
    let seed = Backup::new(b"single offline recipient")?;
    let ready = chain.terms.ready();
    let prefix = &chain.blocks[..ready as usize];
    let node = RegtestNode::import(Engine::Stock, prefix)?;
    let cost = verify_inputs(&plan.coins, &tx, &plan.outputs, Purpose::Joint)?;
    let encoded = glyphteck_delivery::local::encode(&funding)?;
    let pinned: FundingProof = glyphteck_delivery::local::decode(&encoded)?;
    let active = pinned.index.verify(pinned.network, pinned.checkpoint)?;
    let planned = crate::joint::preflight(&node, &active, &plan.publication, &tx)?;
    same_work(
        &planned,
        &[plan.publication.as_slice(), std::slice::from_ref(&tx)].concat(),
    );
    assert_eq!(planned.now.last(), Some(&tx));
    assert!(!planned.deferred.is_empty());
    ensure!(node.height()? == ready);
    plan.retain(&seed, &pinned, &tx)?;
    let pending = recover_settlement(&seed, prefix)?;
    drop(plan);
    for parent in &pending.publication {
        let height = node.height()? + 1;
        node.broadcast_and_mine(parent, height, chain.terms.publication_fee(height, parent)?)?;
    }
    node.broadcast_and_mine(&pending.settlement, chain.terms.settled(), cost)?;
    let paid = Chain::read(&node, chain.terms)?.settled()?;
    ensure!(paid.settlement.payouts.len() == chain.terms.exits);
    node.stop()?;
    Ok(())
}

/// A new holder starts each step with only the public package and current
/// blocks. Test the node's actual admission order, including when every
/// parent starts out absent and the payout connects their clusters.
fn relay_recording(name: &str) -> Result<()> {
    use crate::joint::preflight;
    use glyphteck_regtest::{Engine, RegtestNode};
    let (plan, chain, funding, tx) = recorded_round(name)?;
    let terms = chain.terms;
    let node = RegtestNode::import(Engine::Stock, &chain.blocks[..terms.ready() as usize])?;
    let cost = verify_inputs(&plan.coins, &tx, &plan.outputs, Purpose::Joint)?;
    let id = tx.compute_txid();
    let package = PendingSettlement {
        publication: plan.publication,
        settlement: tx,
    };
    let raw = package.raw();
    let mut missing = package.publication.clone();
    missing.push(package.settlement.clone());
    let mut index = funding.index;
    let mut counts = Vec::new();
    while !missing.is_empty() {
        let saved = PendingSettlement::decode(raw.clone())?;
        let view = index.verify(funding.network, index.tip()?)?;
        ensure!(view.payment(id).is_err());
        let step = preflight(&node, &view, &saved.publication, &saved.settlement)?;
        same_work(&step, &missing);
        ensure!(!step.now.is_empty(), "stalled after confirmation");
        for transaction in &step.now {
            let price = if transaction == &saved.settlement {
                cost
            } else {
                let slot = saved
                    .publication
                    .iter()
                    .position(|t| t == transaction)
                    .context("altered publication")?;
                terms.publication_fee(terms.ready() + 1 + u32::try_from(slot)?, transaction)?
            };
            node.admit(transaction, price)?;
        }
        let seen = preflight(&node, &view, &saved.publication, &saved.settlement)?;
        ensure!(seen.now.is_empty() && seen.deferred == step.deferred);
        counts.push(step.now.len());
        missing = step.deferred;
        node.mine_empty(1)?;
        index.append(&node.block(node.height()?)?)?;
    }
    let tip = index.tip()?;
    let paid = index.verify(funding.network, tip)?;
    let history = paid.payment(id)?;
    assert_eq!(history.payouts.len(), terms.exits);
    assert_eq!(history.completion.height, tip.height);
    assert_eq!(history.completion.confirmations, 1);
    assert!(history.completion.confirmations <= history.settlement.confirmations);
    same_work(
        &preflight(&node, &paid, &package.publication, &package.settlement)?,
        &[],
    );
    // Detaching the last publication block must remove credit even if its
    // transactions are all already back in the node's mempool.
    node.check_rollback(tip.height, |short| {
        let mut partial = index.clone();
        partial.rewind(crate::index::Checkpoint {
            height: tip.height - 1,
            hash: short.block(tip.height - 1)?.block_hash(),
        })?;
        let view = partial.verify(funding.network, partial.tip()?)?;
        ensure!(view.payment(id).is_err());
        let _ = preflight(short, &view, &package.publication, &package.settlement)?;
        Ok(())
    })?;
    println!("{name} relay counts per block {counts:?}");
    node.stop()
}

#[test]
#[ignore = "requires stock bitcoind. no proof generation or signing"]
fn stock_core_relays_the_scheduled_order_from_empty_mempool() -> Result<()> {
    for &(name, _, _) in crate::recordings::RECORDINGS {
        relay_recording(name).with_context(|| format!("stock relay for {name}"))?;
    }
    Ok(())
}

#[test]
#[ignore = "requires stock bitcoind. no proof generation or signing"]
fn stock_core_waits_for_room_to_verify_a_late_payout() -> Result<()> {
    use crate::joint::preflight;
    use glyphteck_regtest::{Engine, RegtestNode};
    let (plan, chain, funding, tx) = recorded()?;
    let t = chain.terms;
    let node = RegtestNode::import(Engine::Stock, &chain.blocks[..t.ready() as usize])?;
    // Existing publishers filled independent clusters before anyone sent
    // the payout. Joining them all would violate the local cluster limits.
    for (slot, part) in plan.publication.iter().enumerate() {
        let price = t.publication_fee(t.ready() + 1 + u32::try_from(slot)?, part)?;
        node.admit(part, price)?;
    }
    let mut index = funding.index;
    let active = index.verify(funding.network, index.tip()?)?;
    // Publication can be observed even when relaying one more
    // transaction would exceed the cluster limit.
    let status = crate::joint::status(&node, &active, &plan.publication, &tx)?;
    assert_eq!(status.tip, index.tip()?);
    assert_eq!(status.payout, crate::joint::PayoutLocation::Unseen);
    assert_eq!(status.parents.in_mempool, t.funders);
    assert_eq!(status.pieces.in_mempool, t.funders * t.layout.pieces());
    assert_eq!(status.pieces.confirmed, 0);
    assert!(status.completion.is_none());
    let refusal = preflight(&node, &active, &plan.publication, &tx)
        .err()
        .context("returned unchecked settlement")?;
    ensure!(
        refusal
            .to_string()
            .contains("no room to check the complete settlement"),
        "{refusal}"
    );
    let reason = node
        .policy_rejection(&tx)?
        .context("expected a cluster limit")?;
    ensure!(reason.contains("too-large-cluster"), "{reason}");
    node.mine_empty(1)?;
    index.append(&node.block(node.height()?)?)?;
    let published = index.verify(funding.network, index.tip()?)?;
    let late = preflight(&node, &published, &plan.publication, &tx)?;
    assert_eq!(late.now, [tx.clone()]);
    ensure!(late.deferred.is_empty());
    node.admit(
        &tx,
        verify_inputs(&plan.coins, &tx, &plan.outputs, Purpose::Joint)?,
    )?;
    node.mine_empty(1)?;
    index.append(&node.block(node.height()?)?)?;
    let final_view = index.verify(funding.network, index.tip()?)?;
    assert_eq!(
        final_view.payment(tx.compute_txid())?.payouts.len(),
        t.exits
    );
    node.stop()
}

#[test]
#[ignore = "requires stock bitcoind. no proof generation or signing"]
fn stock_core_recovers_witnesses_even_after_the_payout_confirms() -> Result<()> {
    use crate::{index::Index, joint::preflight, pqsb::fee};
    use glyphteck_regtest::{Engine, RegtestNode};
    let (approved, chain, funding, tx) = recorded()?;
    let seed = Backup::new(b"returning payee")?;
    approved.retain(&seed, &funding, &tx)?;
    let package = complete(&seed, funding.network)?.raw();
    drop(seed);
    let prefix = &chain.blocks[..chain.terms.ready() as usize];
    let node = RegtestNode::import(Engine::Stock, prefix)?;
    let pending = PendingSettlement::decode(package)?;
    let (parents, reveals) = pending.publication.split_at(chain.terms.funders);
    let mut index: Index = funding.index;
    let submit = |index: &mut Index, payment: &Transaction, sats: u64| -> Result<()> {
        let height = node.height()? + 1;
        node.broadcast_and_mine(payment, height, sats)?;
        index.append(&node.block(height)?)
    };
    for (i, parent) in parents.iter().enumerate() {
        submit(&mut index, parent, fee(&parent.output))?;
        let view = index.verify(funding.network, index.tip()?)?;
        let rest = preflight(&node, &view, &pending.publication, &tx)?;
        same_work(
            &rest,
            &[&pending.publication[i + 1..], std::slice::from_ref(&tx)].concat(),
        );
        assert_eq!(rest.now.last(), Some(&tx));
        if i + 1 == parents.len() {
            assert!(rest.deferred.is_empty());
        }
    }
    let cost = verify_inputs(&approved.coins, &tx, &approved.outputs, Purpose::Joint)?;
    submit(&mut index, &tx, cost)?;
    let id = tx.compute_txid();
    let first = index.verify(funding.network, index.tip()?)?;
    assert!(first.inclusion(id).is_ok() && first.payment(id).is_err());

    // A third party spends just one reward, making the original reveal
    // unusable. The other inputs are independent of that claimant.
    let mut piece = reveals[0].clone();
    piece.input.truncate(1);
    let reward = |tx: &Transaction| -> u64 {
        tx.input
            .iter()
            .map(|input| {
                let point = input.previous_output;
                let parent = parents
                    .iter()
                    .find(|p| p.compute_txid() == point.txid)
                    .unwrap();
                parent.output[point.vout as usize].value.to_sat()
            })
            .sum()
    };
    submit(&mut index, &piece, reward(&piece))?;
    let partial = index.verify(funding.network, index.tip()?)?;
    assert!(partial.payment(id).is_err());
    let status = crate::joint::status(&node, &partial, &pending.publication, &tx)?;
    assert_eq!(
        status.payout,
        crate::joint::PayoutLocation::Confirmed(partial.inclusion(id)?)
    );
    assert_eq!(status.pieces.confirmed, 1);
    assert_eq!(
        status.pieces.unseen + 1,
        chain.terms.funders * chain.terms.layout.pieces()
    );
    assert!(status.completion.is_none());
    let rest = preflight(&node, &partial, &pending.publication, &tx)?;
    assert!(rest.deferred.is_empty());
    assert_eq!(rest.now.len(), reveals.len());
    assert_eq!(rest.now[0].input, reveals[0].input[1..]);
    for reveal in rest.now {
        submit(&mut index, &reveal, reward(&reveal))?;
    }
    let tip = index.tip()?;
    let complete = index.verify(funding.network, tip)?;
    let history = complete.payment(id)?;
    assert_eq!(history.payouts.len(), chain.terms.exits);
    assert!(history.settlement.confirmations > 1);
    assert_eq!(history.completion.height, tip.height);
    assert_eq!(history.completion.confirmations, 1);
    assert_ne!(history.completion.txid, id);
    history.require_confirmations(std::num::NonZeroU32::MIN)?;
    let required = std::num::NonZeroU32::new(2).unwrap();
    assert!(history.require_confirmations(required).is_err());
    let status = crate::joint::status(&node, &complete, &pending.publication, &tx)?;
    assert_eq!(status.completion, Some(history.completion));
    assert_eq!(status.pieces.unseen, 0);
    assert_eq!(status.pieces.in_mempool, 0);
    let compact = index.receipt(funding.network, tip, id)?;
    let receipt = compact.verify(funding.network, tip)?;
    let reduced = receipt.payment(id)?;
    // The first piece was collected separately. A reader who only kept
    // the receipt can still reconstruct the original publication without
    // a wallet or the third party's transaction.
    let archive = receipt.payment_package(id)?;
    assert_eq!(archive.raw(), pending.raw());
    assert!(!archive.publication.contains(&piece));
    assert_eq!(reduced.completion, history.completion);
    assert!(reduced.require_confirmations(required).is_err());
    assert_eq!(reduced.settlement, history.settlement);
    // A shallow reorg can leave the payout buried while taking the
    // complete payment history back out of the confirmed chain.
    let mut prior = compact;
    prior.rewind(crate::index::Checkpoint {
        height: tip.height - 1,
        hash: node.block(tip.height - 1)?.block_hash(),
    })?;
    let shorter = prior.verify(funding.network, prior.tip()?)?;
    assert!(shorter.inclusion(id)?.confirmations > 0);
    assert!(shorter.payment(id).is_err());
    assert!(shorter.payment_package(id).is_err());
    // Try the old receipt on an independent node stopped just before the
    // last reveal. Its empty mempool makes the missing work observable.
    let confirmed = node.blocks(tip.height)?;
    let (_, prior_blocks) = confirmed.split_last().context("missing final block")?;
    let fresh = RegtestNode::import(Engine::Stock, prior_blocks)?;
    let missing = preflight(&fresh, &shorter, &archive.publication, &archive.settlement)?;
    let last = complete.transaction(history.completion.txid)?;
    assert_eq!(missing.now.as_slice(), std::slice::from_ref(last));
    assert!(missing.deferred.is_empty());
    fresh.stop()?;
    // Detaching the same block on a warm node returns that transaction
    // to its mempool. Neither a credit nor a second submission is due.
    node.check_rollback(tip.height, |warm| {
        let status =
            crate::joint::status(warm, &shorter, &archive.publication, &archive.settlement)?;
        assert!(status.completion.is_none());
        assert_eq!(status.pieces.in_mempool, last.input.len());
        assert_eq!(status.pieces.unseen, 0);
        same_work(
            &preflight(warm, &shorter, &archive.publication, &archive.settlement)?,
            &[],
        );
        Ok(())
    })?;
    same_work(
        &preflight(&node, &complete, &pending.publication, &tx)?,
        &[],
    );
    node.mine_empty(1)?;
    index.append(&node.block(tip.height + 1)?)?;
    let later = index.verify(funding.network, index.tip()?)?.payment(id)?;
    assert_eq!(later.completion.confirmations, required.get());
    later.require_confirmations(required)?;
    node.stop()
}

#[test]
#[ignore = "requires stock bitcoind. no proof generation or signing"]
fn a_second_holder_resumes_a_live_mempool_without_duplicate_submissions() -> Result<()> {
    use crate::{joint::preflight, pqsb::fee};
    use glyphteck_regtest::{Engine, RegtestNode};
    let (plan, chain, funding, tx) = recorded()?;
    let node = RegtestNode::import(Engine::Stock, &chain.blocks[..chain.terms.ready() as usize])?;
    let (parents, reveals) = plan.publication.split_at(chain.terms.funders);
    let mut index = funding.index;
    let tip = index.tip()?;
    let view = index.verify(funding.network, tip)?;
    let resume = || preflight(&node, &view, &plan.publication, &tx);
    let parent = &parents[0];
    node.admit(parent, fee(&parent.output))?;
    // Even a matching txid with different witness bytes is not our parent.
    let observed = node.pending_spends(&[parent.input[0].previous_output])?;
    assert!(observed.contains(parent)?);
    let mut changed = parent.clone();
    changed.input[0].witness.clear();
    assert_eq!(parent.compute_txid(), changed.compute_txid());
    assert!(observed.contains(&changed).is_err());
    let initial = resume()?;
    same_work(
        &initial,
        &[&plan.publication[1..], std::slice::from_ref(&tx)].concat(),
    );
    assert_eq!(initial.now.last(), Some(&tx));

    for parent in &parents[1..] {
        node.admit(parent, fee(&parent.output))?;
    }
    let cost = verify_inputs(&plan.coins, &tx, &plan.outputs, Purpose::Joint)?;
    node.admit(&tx, cost)?;
    same_work(&resume()?, reveals);
    let status = crate::joint::status(&node, &view, &plan.publication, &tx)?;
    assert_eq!(status.payout, crate::joint::PayoutLocation::InMempool);
    assert_eq!(status.pieces.in_mempool, 0);
    assert_eq!(
        status.pieces.unseen,
        reveals.iter().map(|r| r.input.len()).sum::<usize>()
    );
    assert!(status.completion.is_none());
    // Another claimant already published one piece of a multi-input reveal.
    let reward = |claim: &Transaction| -> u64 {
        claim
            .input
            .iter()
            .map(|input| {
                let p = input.previous_output;
                parents
                    .iter()
                    .find(|p0| p0.compute_txid() == p.txid)
                    .unwrap()
                    .output[p.vout as usize]
                    .value
                    .to_sat()
            })
            .sum()
    };
    let mut first = reveals[0].clone();
    first.input.truncate(1);
    node.admit(&first, reward(&first))?;
    let rest = resume()?;
    let mut expected = reveals.to_vec();
    expected[0].input.remove(0);
    same_work(&rest, &expected);
    assert!(!rest.now.is_empty() && !rest.deferred.is_empty());
    assert_eq!(rest.now[0].input, reveals[0].input[1..]);
    for reveal in &rest.now {
        node.admit(reveal, reward(reveal))?;
    }
    // A second holder sees the full connected cluster, including another
    // claimant's input. Sending the next member right away really fails.
    let blocked = &rest.deferred[0];
    let reason = node
        .policy_rejection(blocked)?
        .context("expected cluster rejection")?;
    ensure!(
        reason.contains("too-large-cluster"),
        "unexpected policy rejection {reason}"
    );
    let paused = resume()?;
    assert!(paused.now.is_empty());
    assert_eq!(paused.deferred, rest.deferred);
    let id = tx.compute_txid();
    assert!(view.payment(id).is_err());
    assert_eq!(node.height()?, tip.height);
    node.mine_empty(1)?;
    index.append(&node.block(tip.height + 1)?)?;
    let partial = index.verify(funding.network, index.tip()?)?;
    assert!(partial.inclusion(id).is_ok() && partial.payment(id).is_err());
    let tail = preflight(&node, &partial, &plan.publication, &tx)?;
    assert_eq!(tail.now, rest.deferred);
    assert!(tail.deferred.is_empty());
    for reveal in &tail.now {
        node.admit(reveal, reward(reveal))?;
    }
    same_work(&preflight(&node, &partial, &plan.publication, &tx)?, &[]);
    node.mine_empty(1)?;
    index.append(&node.block(tip.height + 2)?)?;
    let confirmed = index.verify(funding.network, index.tip()?)?;
    assert_eq!(confirmed.payment(id)?.payouts.len(), chain.terms.exits);
    same_work(&preflight(&node, &confirmed, &plan.publication, &tx)?, &[]);
    println!(
        "{} reveals admitted, {} after parent confirmation",
        rest.now.len(),
        tail.now.len()
    );
    node.stop()
}
