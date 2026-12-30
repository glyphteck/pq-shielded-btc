use super::*;
use crate::chain::schedule;
use bitcoin::OutPoint;

#[test]
fn an_empty_close_is_explicit_and_bound_to_the_accepted_history() -> Result<()> {
    let seed = Backup::new(&[11; 32])?;
    let wallet = Wallet::from_backup(&seed)?;
    let other = Wallet::new();
    let mut ledger = Ledger::open(OutPoint::null(), other.deposit(19_000)?, schedule()?)?;
    let empty = wallet.scan(&ledger)?;
    assert!(wallet.redeemed(&ledger, &[])?.notes.is_empty());
    assert!(other.redeemed(&ledger, &[]).is_err());
    assert!(Closing::load(&seed, &ledger).is_err());
    let closed = Closing {
        receipt: receipt(&empty, &[])?,
        proofs: vec![],
    };
    seed.reopen()?
        .remember("close", &checkpoint(&ledger)?, || Ok(closed))?;
    let closed = Closing::load(&seed, &ledger)?;
    closed.check(&empty, &[])?;
    assert!(closed.check(&other.scan(&ledger)?, &[]).is_err());
    let mut frames = crate::joint::covered(&closed.proofs, 1)?;
    let frame = crate::joint::take_frame(&mut frames)?;
    assert_eq!(frame.len(), WALLET_PACKET);
    assert!(glyphteck_delivery::local::unpack::<Option<Contribution>>(frame)?.is_none());
    ledger.bind_payments(b"another window");
    assert!(Closing::load(&seed, &ledger).is_err());
    Ok(())
}

fn recorded_funding() -> Result<(Chain, Funding, Ledger, Transcript)> {
    let round = crate::StockRound::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/regtest.json"
    ))?;
    let chain = Chain::confirmed(&round.blocks)?;
    let (initial, publication) = chain.publication()?;
    let terms = chain.terms;
    let transcript = Transcript::read(&publication.parts)?;
    let widths = transcript.windows.iter().map(PaymentWindow::len).collect();
    let funding = Funding {
        network: bitcoin::Network::Regtest,
        limits: WalletLimits {
            max_pending_sats: 1_000_000,
            max_age_blocks: 12,
            min_other_withdrawals: 3,
        },
        deposits: chain
            .deposits()?
            .coins
            .iter()
            .map(|c| c.point.txid)
            .collect(),
        terms,
        rows: publication.rows,
        widths,
        minimum_groups: crate::visibility::MinimumGroupSizes {
            deposits: 3,
            transfers: 2,
            withdrawals: 4,
        },
    };
    Ok((chain, funding, initial, transcript))
}

#[test]
fn a_wallet_cannot_count_its_own_repeated_withdrawals_as_peers() -> Result<()> {
    use crate::visibility::require_other_withdrawals;
    let (_, _, _, transcript) = recorded_funding()?;
    let all = transcript.withdrawals()?;
    let own = all
        .iter()
        .map(|spend| claim(spend))
        .collect::<Result<Vec<_>>>()?;
    assert_eq!(own.len(), 4);
    require_other_withdrawals(&all, &own[..1], 3)?;
    require_other_withdrawals(&all, &own[..2], 2)?;
    assert!(require_other_withdrawals(&all, &own[..2], 3).is_err());
    assert!(require_other_withdrawals(&all, &own, 1).is_err());
    let mut duplicate = all.clone();
    duplicate.push(all[0]);
    assert!(require_other_withdrawals(&duplicate, &own[1..], 2).is_err());
    Ok(())
}

#[test]
fn pending_notes_drop_spent_receipts_and_restart_from_the_opening() -> Result<()> {
    let wallet = Wallet::restore(Zeroizing::new([31; 32]));
    let other = Wallet::restore(Zeroizing::new([32; 32]));
    let original = wallet.encrypt_credit(50_000, [1; 32])?.note()?;
    let change = wallet.encrypt_credit(15_000, [2; 32])?.note()?;
    let unrelated = other.encrypt_credit(10_000, [3; 32])?.note()?;
    let mut altered = change.clone();
    altered.commitment[0] ^= 1;
    let first = nullifier(&original.commitment, &wallet.sk());
    let next = nullifier(&change.commitment, &wallet.sk());
    let opening = [original, unrelated];
    let mut notes = PendingNotes::new(&wallet);
    assert_eq!(notes.advance(&opening, |_| false)?, 50_000);
    assert_eq!(notes.advance(&[change, altered], |nf| *nf == first)?, 15_000);
    assert_eq!(notes.advance(&[], |nf| *nf == first || *nf == next)?, 0);
    let mut fresh = PendingNotes::new(&wallet);
    assert_eq!(fresh.advance(&opening, |_| false)?, 50_000);
    Ok(())
}

#[test]
fn the_pending_limit_applies_to_the_whole_live_balance() -> Result<()> {
    let wallet = Wallet::restore(Zeroizing::new([34; 32]));
    let limits = WalletLimits {
        max_pending_sats: 50_000,
        max_age_blocks: 12,
        min_other_withdrawals: 0,
    };
    let credit = wallet.encrypt_credit(50_000, [1; 32])?;
    let mut ledger = Ledger::open(OutPoint::null(), credit, schedule()?)?;
    let mut notes = PendingNotes::new(&wallet);
    assert_eq!(notes.check(&ledger, 0, limits)?, 50_000);
    let start = ledger.notes().len();
    ledger.apply_at(1, &Envelope::Deposit(wallet.encrypt_credit(1, [2; 32])?))?;
    let err = notes.check(&ledger, start, limits).unwrap_err();
    assert_eq!(err.to_string(), "outside pending payment limits");
    Ok(())
}

#[test]
fn each_restored_window_checks_the_original_proof_before_advancing() -> Result<()> {
    let (chain, funding, mut ledger, transcript) = recorded_funding()?;
    let blocks = &chain.blocks[..chain.terms.ready() as usize];
    let seed = Backup::new(&[33; 32])?;
    let altered = Backup::new(&[33; 32])?;
    funding.pin(&seed)?;
    funding.pin(&altered)?;
    bind(chain.terms, &mut ledger, &funding.rows)?;
    let count = transcript.windows.len();
    for (step, mut window) in transcript.windows.into_iter().enumerate() {
        let checkpoint = Window::next(&ledger, step)?;
        checkpoint.retain(&seed, window.encode()?)?;
        window.apply(&mut ledger, chain.terms.settled())?;
        if step + 1 == count {
            // Preserve the complete payment bodies in an authenticated
            // checkpoint, but withhold the recorded group's evidence.
            let Envelope::AggBatch { proof, .. } = &mut window.groups[0] else {
                bail!("expected a batched payment")
            };
            proof.clear();
        }
        checkpoint.retain(&altered, window.encode()?)?;
    }
    let recovered = recover_pending(&seed, blocks, count)?;
    assert_eq!(recovered.windows, count);
    assert_eq!(recovered.note_root, ledger.tree().root());
    assert_eq!(recovered.pending_sats, 0);
    assert!(recover_pending(&altered, blocks, count).is_err());
    Ok(())
}

#[test]
fn a_funded_prefix_cannot_silently_skip_a_missing_window() -> Result<()> {
    let (chain, mut funding, mut initial, _) = recorded_funding()?;
    let terms = chain.terms;
    let blocks = &chain.blocks[..terms.ready() as usize];
    let seed = Backup::new(&[23; 32])?;
    assert!(recover_pending(&seed, blocks, 0).is_err());
    funding.pin(&seed)?;
    bind(terms, &mut initial, &funding.rows)?;
    let before = recover_pending(&seed, blocks, 0)?;
    assert_eq!(before.windows, 0);
    assert_eq!(before.pending_sats, 0);
    assert_eq!(before.note_root, initial.tree().root());
    assert!(recover_pending(&seed, blocks, 1).is_err());
    assert!(recover_pending(&seed, blocks, funding.widths.len() + 1).is_err());
    assert!(recover_pending(&seed, &blocks[..blocks.len() - 1], 0).is_err());
    assert!(recover_pending(&seed, &chain.blocks, 0).is_err());
    assert!(Funding::load(&seed, bitcoin::Network::Signet).is_err());
    let mut reordered = funding.clone();
    reordered.deposits.reverse();
    assert!(reordered.pin(&seed).is_err());
    let other = Backup::new(&[24; 32])?;
    reordered.pin(&other)?;
    assert!(recover_pending(&other, blocks, 0).is_err());
    let mut longer = funding.clone();
    longer.limits.max_age_blocks += 1;
    assert!(longer.pin(&seed).is_err());
    let mut weakened = funding.clone();
    weakened.minimum_groups.withdrawals = 1;
    assert!(weakened.pin(&seed).is_err());
    funding.widths.push(1);
    assert!(funding.pin(&seed).is_err());
    Ok(())
}

#[test]
#[ignore = "disconnected stock Core, reuses existing payments and signatures"]
fn a_pending_review_requires_live_unspent_deposits() -> Result<()> {
    use crate::{index::FundingProof, pqsb::fee};
    use glyphteck_regtest::{Engine, RegtestNode};
    let (chain, funding, mut ledger, transcript) = recorded_funding()?;
    let height = chain.terms.ready() as usize;
    let blocks = &chain.blocks[..height];
    let funded = Chain::from_blocks(Chain::decode(blocks)?, chain.terms)?;
    let proof = FundingProof::regtest(&funded)?;
    let mut index = proof.index;
    let seed = Backup::new(&[47; 32])?;
    funding.pin(&seed)?;
    bind(chain.terms, &mut ledger, &funding.rows)?;
    let first = &transcript.windows[0];
    let selected = Window::next(&ledger, 0)?;
    selected.retain(&seed, first.encode()?)?;
    let node = RegtestNode::import(Engine::Stock, blocks)?;
    let live = |idx: &crate::index::Index, n| {
        review_pending(&node, &seed, proof.network, idx, idx.tip()?, n)
    };
    let review = live(&index, 1)?;
    assert_eq!(review.selected_prefix, recover_pending(&seed, blocks, 1)?);
    assert_eq!(review.scheduled_windows, transcript.windows.len());
    assert_eq!(review.checked_at, proof.checkpoint);
    assert!(review.fully_funded_at <= proof.checkpoint.height);
    assert!(live(&index, 2).is_err());
    let encoded = encode(&review)?;
    assert_eq!(
        glyphteck_delivery::local::decode::<PendingReview>(&encoded)?,
        review
    );
    // The wallet's own tip moves. Old histories remain readable exactly at
    // the deadline and beyond it, even though new payments are no longer due.
    let until = review.fully_funded_at + review.limits.max_age_blocks;
    for _ in node.height()?..until {
        node.mine_empty(1)?;
        index.append(&node.block(node.height()?)?)?;
    }
    let last = live(&index, 1)?;
    assert_eq!(last.checked_at.height, until);
    assert!(!last.past_age_limit);
    node.mine_empty(1)?;
    assert!(live(&index, 1).is_err());
    index.append(&node.block(node.height()?)?)?;
    let expired = live(&index, 1)?;
    assert!(expired.past_age_limit);
    assert_eq!(expired.selected_prefix, review.selected_prefix);
    assert_eq!(expired.fully_funded_at, review.fully_funded_at);
    let parent = Chain::decode(&chain.blocks[height..height + 1])?
        .remove(0)
        .txdata
        .remove(1);
    node.admit(&parent, fee(&parent.output))?;
    assert!(live(&index, 0).is_err());
    node.mine_empty(1)?;
    assert!(live(&index, 0).is_err());
    index.append(&node.block(node.height()?)?)?;
    assert!(live(&index, 0).is_err());
    node.stop()
}

#[test]
fn an_expired_window_allows_only_an_exact_replay() -> Result<()> {
    let seed = Backup::new(&[7; 32])?;
    let limits = WalletLimits {
        max_pending_sats: 25_000,
        max_age_blocks: 2,
        min_other_withdrawals: 0,
    };
    limits.amount(25_000)?;
    assert!(limits.amount(25_001).is_err());
    assert!(
        WalletLimits {
            max_pending_sats: 0,
            ..limits
        }
        .amount(0)
        .is_err()
    );
    let slot = Window {
        slot: "window-0".into(),
        previous: vec![1, 2],
    };
    assert_eq!(limits.admit(2, &slot, &seed)?, None);
    assert!(limits.admit(3, &slot, &seed).is_err());
    slot.retain(&seed, vec![9])?;
    assert_eq!(limits.admit(3, &slot, &seed)?, Some(vec![9]));
    slot.retain(&seed, vec![9])?;
    assert!(slot.retain(&seed, vec![10]).is_err());
    let next = Window {
        slot: "window-1".into(),
        previous: vec![2, 3],
    };
    assert!(limits.admit(3, &next, &seed).is_err());
    Ok(())
}

#[test]
fn a_checkpoint_cannot_change_parent_or_history_after_restart() -> Result<()> {
    let seed = Backup::new(&[1; 32])?;
    let window = Window {
        slot: "window-0".into(),
        previous: vec![1, 2],
    };
    assert!(window.read(&seed).is_err());
    window.retain(&seed, vec![3, 4])?;
    window.retain(&seed, vec![3, 4])?;
    assert!(window.retain(&seed, vec![3, 5]).is_err());
    assert_eq!(window.read(&seed)?, [3, 4]);
    let different = Window {
        previous: vec![2, 1],
        ..window
    };
    assert!(different.read(&seed).is_err());
    assert!(different.retain(&seed, vec![3, 4]).is_err());
    Ok(())
}

#[test]
fn viewing_capability_matches_only_its_own_authenticated_notes() -> Result<()> {
    let seed = Backup::new(&[3; 32])?;
    let wallet = Wallet::from_backup(&seed)?;
    let view = wallet.incoming_view();
    let viewing_backup = Backup::new(&view.export_secret()?)?;
    assert!(Wallet::from_backup(&viewing_backup).is_err());
    assert!(IncomingView::from_backup(&seed).is_err());
    let reader = IncomingView::from_backup(&viewing_backup)?;
    let other = Wallet::new();
    let mut ledger = Ledger::open(OutPoint::null(), other.deposit(30_000)?, schedule()?)?;
    let deposit = wallet.deposit(17_000)?;
    let commitment = deposit.note()?.commitment;
    let mut altered = deposit.clone();
    altered.sats += 1;
    ledger.apply_at(1, &Envelope::Deposit(deposit))?;
    ledger.apply_at(2, &Envelope::Deposit(altered))?;
    let history = reader.history(&ledger)?;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].position, 1);
    assert_eq!(history[0].commitment, commitment);
    assert_eq!(history[0].opening.value, 17_000);
    assert_eq!(wallet.scan(&ledger)?.balance()?, 17_000);
    assert_eq!(other.scan(&ledger)?.balance()?, 30_000);
    Ok(())
}
