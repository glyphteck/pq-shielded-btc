use super::*;
use glyphteck_delivery::recovery::Backup;
use glyphteck_payments::Payment;

impl Wallet {
    // Keep the synthetic wallet's decryption key inside the wallet tests.
    // Only the shared delivery codec is expected to understand this width.
    pub(crate) fn assert_payment_slot(&self, slot: &Delivery, expected: Option<u64>) -> Result<()> {
        assert!(self.incoming_view().open(slot).is_err());
        let mut bytes = slot.memo.as_slice();
        let memo = Memo::read(&mut bytes, glyphteck_delivery::NoteSize::Payment)?;
        assert!(bytes.is_empty());
        let opened = open_note(&self.decryption(), &slot.commitment, &memo);
        assert_eq!(opened.as_ref().map(|n| n.value), expected);
        if let Some(opening) = opened {
            assert!(opening.content_type.is_empty() && opening.payload.is_empty());
            let note = Note {
                owner: self.owner(),
                value: opening.value,
                blind: opening.blinding,
            };
            assert_eq!(note.commitment(), slot.commitment);
        }
        Ok(())
    }
}

#[test]
fn a_returning_holder_can_merge_small_receipts_without_a_payout() -> Result<()> {
    let seed = Backup::new(&[5; 32])?;
    let wallet = Wallet::recover(&seed)?;
    let make = |value| -> Result<Deposit> {
        let (note, sealed) = wallet.address().deliver(value)?;
        Ok(Deposit {
            tag: note.tag(),
            value,
            change_root: [9; 32],
            memo: sealed.memo,
        })
    };
    let initial = make(100)?;
    let (mut pool, _) = Pool::open([2; 32], 0, initial.value, &initial).context("pool")?;
    let mut history = vec![initial.delivery()];
    for value in [200, 500, 30_000] {
        let deposit = make(value)?;
        history.push(deposit.delivery());
        let (next, _) = pool
            .advance(&pool::Event::Deposit(deposit), Some(value), value)
            .context("deposit")?;
        pool = next.context("missing pool")?;
    }
    let mut available = 30_800;
    let fee = 2_000;
    for remaining in [3, 2] {
        let restored = Wallet::recover(&seed)?;
        let inputs = restored.scan(&pool, &history)?;
        let (event, secret) = restored.spend(&pool, inputs, vec![], None, fee)?;
        assert!(pool.authorize(&event, &secret, available, fee));
        available -= fee;
        let (Some(next), None) = pool.advance(&event, None, available).context("merge")? else {
            anyhow::bail!("unexpected public payout")
        };
        let pool::Event::Spend { notes, .. } = event else {
            anyhow::bail!("expected spend")
        };
        history.extend(notes);
        let recovered = restored.scan(&next, &history)?;
        assert_eq!(recovered.len(), remaining);
        assert_eq!(recovered.iter().map(|n| n.value).sum::<u64>(), available);
        pool = next;
    }
    let inputs = wallet.scan(&pool, &history)?;
    assert!(wallet.spend(&pool, inputs, vec![], None, fee).is_err());
    Ok(())
}

#[test]
fn two_payees_share_one_pool_transition_and_fee() -> Result<()> {
    let wallet = |n| Wallet::recover(&Backup::new(&[n; 32])?);
    let payer = wallet(1)?;
    let a = wallet(2)?;
    let b = wallet(3)?;
    let (note, initial) = payer.address().deliver(30_000)?;
    let deposit = Deposit {
        tag: note.tag(),
        value: note.value,
        change_root: [1; 32],
        memo: initial.memo.clone(),
    };
    let (pool, _) = Pool::open([7; 32], 0, note.value, &deposit).context("opening")?;
    let mut history = vec![initial];
    let send = |amount| {
        payer.spend(
            &pool,
            payer.scan(&pool, &history)?,
            vec![(a.address(), 10_000), (b.address(), amount)],
            None,
            2_000,
        )
    };
    assert!(send(17_999).is_err());
    assert!(send(18_001).is_err());
    let (event, secrets) = send(18_000)?;
    assert!(pool.authorize(&event, &secrets, note.value, 2_000));
    let (Some(next), None) = pool.advance(&event, None, 28_000).context("advance")? else {
        anyhow::bail!("expected one continuing pool")
    };
    let pool::Event::Spend { notes, .. } = event else {
        anyhow::bail!("expected spend")
    };
    history.extend(notes);
    assert!(payer.scan(&next, &history)?.is_empty());
    assert_eq!(payer.incoming_view().history(&next, &history)?.len(), 1);
    for (receiver, amount) in [(&a, 10_000), (&b, 18_000)] {
        let notes = receiver.scan(&next, &history)?;
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].value, amount);
        assert!(receiver.scan(&pool, &history[..1])?.is_empty());
    }
    Ok(())
}

#[test]
fn pool_tracking_follows_spends_and_refuses_stale_grants() -> Result<()> {
    let seed = Backup::new(&[4; 32])?;
    let owner = Wallet::recover(&seed)?;
    let other = Wallet::recover(&Backup::new(&[7; 32])?)?;
    let key = Backup::new(&IncomingView::export_for_scanner(&seed)?)?;
    let view = IncomingView::from_backup(&key)?;
    let make = |who: &Wallet, value| -> Result<Deposit> {
        let (note, sealed) = who.address().deliver(value)?;
        Ok(Deposit {
            tag: note.tag(),
            value,
            change_root: [9; 32],
            memo: sealed.memo,
        })
    };
    let initial = make(&owner, 30_000)?;
    let mut history = vec![initial.delivery()];
    let open = |id| Pool::open(id, 0, initial.value, &initial).context("opening");
    let (pool, _) = open([1; 32])?;
    let raw = owner.export_tracking(&pool, &history)?;
    let grant = Backup::new(&raw)?;
    assert!(IncomingView::from_backup(&grant).is_err());
    assert!(Wallet::recover(&grant).is_err());
    let original = view.tracked_balance(&pool, &history, &grant)?;
    assert_eq!(
        (
            original.unspent_note_sats,
            original.unspent_notes,
            original.spent_notes
        ),
        (30_000, 1, 0)
    );
    assert!(
        view.tracked_balance(&open([2; 32])?.0, &history, &grant)
            .is_err()
    );
    assert!(
        other
            .incoming_view()
            .tracked_balance(&pool, &history, &grant)
            .is_err()
    );
    assert!(
        view.tracked_balance(&pool, &history, &Backup::new(&raw[..raw.len() - 1])?)
            .is_err()
    );
    let mut wrong = raw.clone();
    wrong[..4].copy_from_slice(b"gsm1");
    assert!(
        view.tracked_balance(&pool, &history, &Backup::new(&wrong)?)
            .is_err()
    );

    // Pay both recipients exactly, leaving no change for the scanner.
    let second = Wallet::recover(&Backup::new(&[8; 32])?)?;
    let (event, secrets) = owner.spend(
        &pool,
        owner.scan(&pool, &history)?,
        vec![(other.address(), 10_000), (second.address(), 18_000)],
        None,
        2_000,
    )?;
    assert!(pool.authorize(&event, &secrets, initial.value, 2_000));
    let (Some(next), None) = pool.advance(&event, None, 28_000).context("advance")? else {
        anyhow::bail!("expected continuing pool")
    };
    let pool::Event::Spend { notes, .. } = event else {
        anyhow::bail!("expected spend")
    };
    history.extend(notes);
    let spent = view.tracked_balance(&next, &history, &grant)?;
    assert_eq!(
        (
            spent.unspent_note_sats,
            spent.unspent_notes,
            spent.spent_notes
        ),
        (0, 0, 1)
    );
    assert_eq!(
        view.tracked_balance(&pool, &history[..1], &grant)?,
        original
    );

    let new_receipt = make(&owner, 12_000)?;
    history.push(new_receipt.delivery());
    let (Some(updated), None) = next
        .advance(&pool::Event::Deposit(new_receipt), Some(12_000), 12_000)
        .context("deposit")?
    else {
        anyhow::bail!("expected new receipt")
    };
    assert!(view.tracked_balance(&updated, &history, &grant).is_err());
    let renewed = Backup::new(&owner.export_tracking(&updated, &history)?)?;
    assert!(
        view.tracked_balance(&next, &history[..3], &renewed)
            .is_err()
    );
    drop(owner);
    drop(seed);
    let latest = view.tracked_balance(&updated, &history, &renewed)?;
    assert_eq!(
        (
            latest.unspent_note_sats,
            latest.unspent_notes,
            latest.spent_notes
        ),
        (12_000, 1, 1)
    );
    // A different public prefix with unchanged receipts still needs approval.
    history[1].memo[100] ^= 1;
    assert!(view.tracked_balance(&updated, &history, &renewed).is_err());
    Ok(())
}

#[test]
fn the_scanner_and_spending_wallet_reject_each_others_backups() -> Result<()> {
    let seed = Backup::new(&[77; 32])?;
    let bytes = IncomingView::export_for_scanner(&seed)?;
    assert_eq!(bytes.len(), 100);
    let scanner = Backup::new(&bytes)?;
    assert!(Wallet::recover(&scanner).is_err());
    assert!(IncomingView::from_backup(&seed).is_err());
    let mut foreign = bytes.clone();
    foreign[..4].copy_from_slice(b"gsv2");
    let mut long = bytes.clone();
    long.push(0);
    for invalid in [&bytes[..99], foreign.as_slice(), long.as_slice()] {
        assert!(IncomingView::from_backup(&Backup::new(invalid)?).is_err());
    }
    let view = IncomingView::from_backup(&scanner)?;
    let wallet = Wallet::recover(&seed)?;
    assert_eq!(view.owner, wallet.owner());
    assert!(
        glyphteck_delivery::public_key(view.delivery.encapsulation_key())
            == glyphteck_delivery::public_key(&wallet.address().kem)
    );
    Ok(())
}

#[test]
fn incoming_history_checks_positions_and_needs_no_spending_key() -> Result<()> {
    let backup = Backup::new(&[2; 32])?;
    let (note, d) = Wallet::recover(&backup)?.address().deliver(90_000)?;
    let scanner = Backup::new(&IncomingView::export_for_scanner(&backup)?)?;
    drop(backup);
    let view = IncomingView::from_backup(&scanner)?;
    let deposit = Deposit {
        tag: note.tag(),
        value: note.value,
        change_root: [9; 32],
        memo: d.memo.clone(),
    };
    let (pool, _) = Pool::open([3; 32], 1, note.value, &deposit).context("pool")?;
    let history = view.history(&pool, std::slice::from_ref(&d))?;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].opening.value, note.value);
    assert_eq!(history[0].position, 0);
    assert!(view.history(&pool, &[]).is_err());
    let unrelated = IncomingView::export_for_scanner(&Backup::new(&[4; 32])?)?;
    let other = IncomingView::from_backup(&Backup::new(&unrelated)?)?;
    assert!(other.history(&pool, std::slice::from_ref(&d))?.is_empty());
    let mut corrupted = d.clone();
    corrupted.memo[200] ^= 1;
    assert!(view.history(&pool, &[corrupted])?.is_empty());
    let mut substituted = d;
    substituted.commitment[0] ^= 1;
    assert!(view.history(&pool, &[substituted]).is_err());
    Ok(())
}
