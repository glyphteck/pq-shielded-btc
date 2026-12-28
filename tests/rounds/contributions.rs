//! Reuse only published transaction bytes. A recorded one-input
//! contribution models a wallet that durably signed and then disappeared.
use super::*;
use crate::exit::settlement_handoff::recorded;
use bitcoin::consensus::serialize;
use zeroize::Zeroizing;

/// Populate only the public readiness result from a recorded input. This
/// exercises the actual review, selection and recovery journals without
/// asking a signer to repeat a one-use operation.
fn select_recorded(
    seed: &Backup,
    store: &Store,
    funding: &FundingProof,
    slot: usize,
    plan: &Distribution,
    draft: &Transaction,
) -> Result<Authorization> {
    let coin = plan
        .coins
        .iter()
        .find(|c| c.point == draft.input[0].previous_output)
        .context("missing reserve")?;
    Review::retain(seed, funding, plan, Some((slot, coin)))?;
    let review = Review::reopen(seed, funding.network)?;
    let number = crate::joint::draft_number(draft.lock_time)?;
    let key = review.key(store)?;
    let proposal = review.proposal(number)?;
    let intent = pqsb::Request::new(coin, &proposal).intent()?;
    let sequence: Option<u32> =
        key.reopen()?
            .remember(&pqsb::draft_slot(&proposal), &intent, || {
                Ok(Some(draft.input[0].sequence.0))
            })?;
    ensure!(sequence == Some(draft.input[0].sequence.0));
    let id = plan.agreement(funding.network, draft.lock_time)?;
    ensure!(review.probe(seed, store, number)?);
    review.select(seed, store, number, id)?;
    let saved = Authorization::reopen(seed, funding.network)?;
    ensure!(saved.prepared(id)?.2 == draft);
    Ok(saved)
}

fn during_handoff(
    check: impl FnOnce(&Backup, &Store, Vec<Share>, PendingSettlement) -> Result<()>,
) -> Result<()> {
    let (plan, _, funding, tx) = recorded()?;
    let path = std::env::temp_dir().join(format!("rescue-{:032x}", rand::random::<u128>()));
    let payee = Backup::new(b"non-funding payee")?;
    Review::retain(&payee, &funding, &plan, None)?;
    let mut shares = vec![];
    Store::run("contributions", &path, |store| {
        let mut wallets = vec![];
        for (i, input) in tx.input.iter().enumerate() {
            let seed = Backup::new(b"public settlement replay")?;
            let key = store.record(&format!("coin-{i}"), || {
                Ok(Zeroizing::new(vec![i as u8; 32]))
            })?;
            let mut signed = tx.clone();
            signed.input = vec![input.clone()];
            let mut draft = signed.clone();
            draft.input[0].witness = Default::default();
            use crate::signet::{Decision, Prepared};
            let approved = select_recorded(&seed, store, &funding, i, &plan, &draft)?;
            let id = plan.agreement(funding.network, tx.lock_time)?;
            ensure!(approved.agreement()? == id);
            let mut wrong = id;
            wrong[0] ^= 1;
            assert!(approved.prepared(wrong).is_err());
            let (key_slot, coin, request) = approved.prepared(id)?;
            ensure!(key_slot == i && coin == &plan.coins[i] && request == &draft);
            let status =
                || Prepared::from_approval(&Authorization::reopen(&seed, funding.network)?, store);
            let initial = status()?;
            assert_eq!(initial.state, Decision::Unsigned);
            ensure!(
                initial.agreement == hex::encode(id)
                    && initial.reserve == coin.point
                    && initial.reserve_sats == coin.sats()
                    && initial.number == crate::joint::draft_number(tx.lock_time)?
                    && initial.sequence == input.sequence.0
                    && initial.withdrawals == funding.terms.exits
            );
            assert!(approved.own(store).is_err());
            let mut other = draft.clone();
            other.input[0].sequence = bitcoin::Sequence(input.sequence.0 ^ 1);
            assert!(select_recorded(&seed, store, &funding, i, &plan, &other).is_err());
            assert!(Authorization::reopen(&seed, Network::Signet).is_err());
            let request = pqsb::Request::new(coin, &draft).intent()?;
            // Simulate a crash before the result, then restore exactly
            // the published signature. No signer is loaded in this test.
            assert!(
                key.reopen()?
                    .decide(&request, |_| bail!("interrupted"))
                    .is_err()
            );
            assert!(approved.own(store).is_err());
            assert_eq!(status()?.state, Decision::Pending);
            key.reopen()?.decide(&request, |_| Ok(serialize(&signed)))?;
            assert_eq!(status()?.state, Decision::Signed);
            let live = approved.issued(signed)?.export()?;
            drop(approved);
            let saved = Authorization::reopen(&seed, funding.network)?
                .own(store)?
                .export()?;
            assert_eq!(saved, live);
            assert!(Share::read(&(saved.clone() + "00")).is_err());
            shares.push(Share::read(&saved)?);
            wallets.push(seed);
        }
        assert!(Share::read(&"ab".repeat(8193)).is_err());
        let assemble = |parts| plan.assemble(funding.network, tx.lock_time, parts);
        let mut wrong = shares.clone();
        wrong[0].agreement[0] ^= 1;
        assert!(assemble(wrong).is_err());
        let mut replay = shares.clone();
        replay[0] = replay[1].clone();
        assert!(assemble(replay).is_err());
        assert!(assemble(shares[1..].to_vec()).is_err());
        let mut unknown = shares.clone();
        unknown[0].input.previous_output = bitcoin::OutPoint::null();
        assert!(assemble(unknown).is_err());
        let mut different = plan.clone();
        different.publication.swap(0, 1);
        assert!(
            different
                .assemble(funding.network, tx.lock_time, shares.clone())
                .is_err()
        );
        assert!(
            plan.assemble(Network::Signet, tx.lock_time, shares.clone())
                .is_err()
        );
        ensure!(!wallets.is_empty());
        for (i, wallet) in wallets.iter().enumerate() {
            let mut others = shares.clone();
            others.remove(i);
            others.reverse();
            let issued = Authorization::reopen(wallet, funding.network)?;
            let joined = issued.reassemble(store, others)?;
            assert_eq!(joined.settlement, tx);
            assert_eq!(joined.publication, plan.publication);
        }
        Ok(())
    })?;
    // No funding wallet survives. A recipient with only its own encrypted
    // agreement and the already issued shares can still complete delivery.
    let reopen = || Authorization::reopen(&payee, funding.network);
    Store::run("recipient", &path, |empty| {
        assert!(empty.existing("coin-0").is_err());
        assert!(reopen()?.own(empty).is_err());
        assert!(reopen()?.agreement().is_err());
        assert!(reopen()?.reassemble(empty, vec![]).is_err());
        assert!(reopen()?.reassemble(empty, shares[1..].to_vec()).is_err());
        assert!(Review::retain(&payee, &funding, &plan, Some((0, &plan.coins[0]))).is_err());
        let mut other = plan.clone();
        other.outputs.swap(0, 1);
        assert!(Review::retain(&payee, &funding, &other, None).is_err());
        let mut changed = shares.clone();
        changed[0].at = LockTime::ZERO;
        assert_ne!(tx.lock_time, LockTime::ZERO);
        assert!(reopen()?.reassemble(empty, changed).is_err());
        shares.reverse();
        let joined = reopen()?.reassemble(empty, shares.clone())?;
        assert_eq!(joined.settlement, tx);
        assert_eq!(joined.publication, plan.publication);
        check(&payee, empty, shares, joined)
    })
}

#[test]
fn a_funder_can_recover_the_search_before_the_coordinator_selects_a_draft() -> Result<()> {
    use crate::joint::{draft_number, draft_time};
    use glyphteck_delivery::recovery::SigningState;
    let (plan, _, funding, tx) = recorded()?;
    let path = std::env::temp_dir().join(format!("search-{:032x}", rand::random::<u128>()));
    let seed = Backup::new(b"lost coordinator")?;
    let coin = &plan.coins[0];
    let number = draft_number(tx.lock_time)?;
    let expected = plan.agreement(funding.network, tx.lock_time)?;
    assert!(draft_time(0).is_err() && draft_time(4097).is_err());
    assert!(draft_number(LockTime::ZERO).is_err());
    assert_eq!(draft_number(draft_time(4096)?)?, 4096);
    let other = if number == 1 { 2 } else { 1 };
    let rejected = if number == 3 { 4 } else { 3 };
    Store::session("contributions", &path, |store| {
        let key = store.record("coin-2", || Ok(Zeroizing::new(vec![2; 32])))?;
        Review::retain(&seed, &funding, &plan, Some((2, coin)))?;
        let review = Review::reopen(&seed, funding.network)?;
        assert!(review.select(&seed, store, number, expected).is_err());
        for (attempt, result) in [
            (number, Some(tx.input[0].sequence.0)),
            (other, Some(19)),
            (rejected, None),
        ] {
            let draft = review.proposal(attempt)?;
            let request = pqsb::Request::new(coin, &draft).intent()?;
            key.reopen()?
                .remember(&pqsb::draft_slot(&draft), &request, || Ok(result))?;
        }
        assert_eq!(key.reopen()?.signing_state()?, SigningState::Unused);
        assert!(Authorization::reopen(&seed, funding.network).is_err());
        Ok(())
    })?;
    Store::run("contributions", &path, |store| {
        let review = Review::reopen(&seed, funding.network)?;
        assert!(review.probe(&seed, store, number)?);
        assert!(!review.probe(&seed, store, rejected)?);
        assert!(
            review
                .select(&seed, store, rejected, review.agreement(rejected)?)
                .is_err()
        );
        assert!(review.select(&seed, store, other, expected).is_err());
        assert!(Authorization::reopen(&seed, funding.network).is_err());
        review.select(&seed, store, number, expected)?;
        review.select(&seed, store, number, expected)?;
        assert!(
            review
                .select(&seed, store, other, review.agreement(other)?)
                .is_err()
        );
        assert!(review.probe(&seed, store, other).is_err());
        let authorized = Authorization::reopen(&seed, funding.network)?;
        let (slot, reserve, draft) = authorized.prepared(expected)?;
        assert_eq!(slot, 2);
        ensure!(coin == reserve && draft.input[0].sequence == tx.input[0].sequence);
        assert_eq!(
            review.key(store)?.reopen()?.signing_state()?,
            SigningState::Unused
        );
        assert!(authorized.own(store).is_err());
        Ok(())
    })
}

#[test]
fn an_interrupted_refund_cannot_be_resumed_as_a_payout() -> Result<()> {
    use crate::signet::{Decision, Prepared};
    let (plan, _, funding, mut draft) = recorded()?;
    draft.input.truncate(1);
    draft.input[0].witness.clear();
    let coin = &plan.coins[0];
    let seed = Backup::new(b"interrupted refund")?;
    let mut refund = draft.clone();
    refund.output.truncate(1);
    refund.output[0].value = bitcoin::Amount::from_sat(coin.sats() - 5_000);
    let intent = pqsb::Request::new(coin, &refund).intent()?;
    let path = std::env::temp_dir().join(format!("refund-{:032x}", rand::random::<u128>()));
    Store::run("contributions", &path, |store| {
        let key = store.record("coin-0", || Ok(Zeroizing::new(vec![1; 32])))?;
        select_recorded(&seed, store, &funding, 0, &plan, &draft)?;
        let state = || -> Result<Decision> {
            let approval = Authorization::reopen(&seed, funding.network)?;
            Ok(Prepared::from_approval(&approval, store)?.state)
        };
        assert_eq!(state()?, Decision::Unsigned);
        assert!(
            key.reopen()?
                .decide(&intent, |_| bail!("interrupted"))
                .is_err()
        );
        assert_eq!(state()?, Decision::OtherSpend);
        let review = Review::reopen(&seed, funding.network)?;
        let number = crate::joint::draft_number(draft.lock_time)?;
        assert!(review.probe(&seed, store, number).is_err());
        assert!(
            review
                .select(&seed, store, number, review.agreement(number)?)
                .is_err()
        );
        let payout = pqsb::Request::new(coin, &draft).intent()?;
        assert!(key.reopen()?.decide(&payout, |_| unreachable!()).is_err());
        key.reopen()?.decide(&intent, |_| Ok(serialize(&refund)))?;
        assert_eq!(state()?, Decision::OtherSpend);
        Ok(())
    })
}

#[test]
fn funders_can_finish_a_lost_handoff_in_any_order() -> Result<()> {
    during_handoff(|_, _, _, _| Ok(()))
}

#[test]
#[ignore = "stock Core review after losing the driver, no signer or prover"]
fn stock_core_rechecks_a_staged_approval_before_any_signature() -> Result<()> {
    use glyphteck_regtest::{Engine, RegtestNode};
    let (plan, chain, funding, mut draft) = recorded()?;
    let node = RegtestNode::import(Engine::Stock, &chain.blocks[..chain.terms.ready() as usize])?;
    draft.input.truncate(1);
    draft.input[0].witness.clear();
    let seed = Backup::new(b"staged decision")?;
    let path = std::env::temp_dir().join(format!("staged-{:032x}", rand::random::<u128>()));
    Store::run("contributions", &path, |store| {
        store.record("coin-1", || Ok(Zeroizing::new(vec![1; 32])))?;
        select_recorded(&seed, store, &funding, 1, &plan, &draft)?;
        Ok(())
    })?;
    let approval = Authorization::reopen(&seed, funding.network)?;
    let check = |p: &Authorization| {
        p.review
            .check_prepared(&node, &funding.index, funding.checkpoint)
    };
    check(&approval)?;
    let mut changed = Authorization::reopen(&seed, funding.network)?;
    changed.review.plan.outputs.swap(0, 1);
    assert!(check(&changed).is_err());
    let mut wrong = funding.checkpoint;
    wrong.height -= 1;
    assert!(
        approval
            .review
            .check_prepared(&node, &funding.index, wrong)
            .is_err()
    );
    // A different member's publication already in flight is enough to
    // stop the new decision. Completed shares can still be read separately.
    let parent = &plan.publication[1];
    node.admit(parent, pqsb::fee(&parent.output))?;
    assert!(check(&approval).is_err());
    node.stop()
}

#[test]
#[ignore = "stock Core replay of a reassembled transaction without a signer or prover"]
fn core_admits_reassembled_contributions() -> Result<()> {
    use glyphteck_regtest::{Engine, RegtestNode};
    let (_, chain, funding, tx) = recorded()?;
    during_handoff(|seed, store, shares, joined| {
        let node =
            RegtestNode::import(Engine::Stock, &chain.blocks[..chain.terms.ready() as usize])?;
        let view = funding.index.verify(funding.network, funding.checkpoint)?;
        let restore = |peers| {
            Authorization::reopen(seed, funding.network)?.restore(
                seed,
                store,
                &node,
                &view,
                Evidence::Contributions(peers),
            )
        };
        // A digest identifies the expected group. Only Core checks
        // the actual witnesses against the selected UTXO set.
        let mut changed = shares.clone();
        let mut items = changed[0].input.witness.to_vec();
        items[0][0] ^= 1;
        changed[0].input.witness = bitcoin::Witness::from_slice(&items);
        assert!(restore(changed).is_err());
        assert!(complete(seed, funding.network).is_err());
        assert_eq!(restore(shares)?.raw(), joined.raw());
        assert_eq!(complete(seed, funding.network)?.settlement, tx);
        node.stop()
    })
}

#[test]
#[ignore = "requires stock bitcoind. no signing or proving"]
fn stock_core_restores_the_lost_package_without_wallet_messages() -> Result<()> {
    use glyphteck_regtest::{Engine, RegtestNode};
    let (plan, chain, funding, tx) = recorded()?;
    let n = funding.network;
    let prefix = &chain.blocks[..chain.terms.ready() as usize];
    let first = Backup::new(b"recipient awaiting payout")?;
    let second = Backup::new(b"recipient offline until confirmation")?;
    Review::retain(&first, &funding, &plan, None)?;
    Review::retain(&second, &funding, &plan, None)?;
    let node = RegtestNode::import(Engine::Stock, prefix)?;
    let path = std::env::temp_dir().join(format!("observe-{:032x}", rand::random::<u128>()));
    Store::run("recipient", &path, |empty| {
        assert!(empty.existing("coin-0").is_err());
        let observe = |seed: &Backup, view: &Verified| {
            Authorization::reopen(seed, n)?.restore(seed, empty, &node, view, Evidence::Observed)
        };
        let mut index = funding.index.clone();
        let tip = index.verify(n, index.tip()?)?;
        for parent in &plan.publication[..chain.terms.funders] {
            node.admit(parent, pqsb::fee(&parent.output))?;
        }
        assert!(observe(&first, &tip).is_err());
        assert!(complete(&first, n).is_err());

        // The coordinator releases the payout but no data witnesses.
        // No share files, wallet messages or signed package were delivered.
        node.admit(
            &tx,
            verify_inputs(&plan.coins, &tx, &plan.outputs, Purpose::Joint)?,
        )?;
        let seen = observe(&first, &tip)?;
        assert_eq!(seen.settlement, tx);
        assert_eq!(seen.publication, plan.publication);
        assert_eq!(complete(&first, n)?.raw(), seen.raw());
        assert!(tip.payment(tx.compute_txid()).is_err());
        node.mine_empty(1)?;
        index.append(&node.block(node.height()?)?)?;
        let mined = index.verify(n, index.tip()?)?;
        assert!(mined.inclusion(tx.compute_txid()).is_ok());
        assert!(mined.payment(tx.compute_txid()).is_err());
        assert!(complete(&second, n).is_err());
        assert_eq!(observe(&second, &mined)?.raw(), seen.raw());
        Ok(())
    })?;
    node.stop()?;

    // Start again on the funded branch. An offline copy of the recovered
    // package still works when both the block and mempool entry are gone.
    let fresh = RegtestNode::import(Engine::Stock, prefix)?;
    let tip = funding.index.verify(n, funding.checkpoint)?;
    for holder in [first, second] {
        let saved = complete(&holder, n)?;
        let relay = preflight(&fresh, &tip, &saved.publication, &saved.settlement)?;
        assert_eq!(relay.now.last(), Some(&tx));
        assert_eq!(
            relay.now.len() + relay.deferred.len(),
            plan.publication.len() + 1
        );
    }
    fresh.stop()
}
