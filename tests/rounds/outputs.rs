use super::*;
use crate::{chain::schedule, ledger::Ledger};
use bitcoin::OutPoint;

#[test]
fn self_deposit_recovers_from_the_view_and_a_fresh_salt() -> Result<()> {
    use crate::memo::recovery::Backup;
    let wallet = Wallet::new();
    let view = wallet.incoming_view();
    let restored = IncomingView::from_backup(&Backup::new(&view.export_secret()?)?)?;
    let note = wallet.issue(60_000, DepositKind::Derived)?;
    let second = wallet.issue(60_000, DepositKind::Derived)?;
    assert_ne!(note.hidden, second.hidden);
    assert_ne!(note.memo, second.memo);
    assert_eq!(note.encode()?.len(), 73);
    let body = note.encode()?;
    assert_eq!(Envelope::decode(&body)?, Envelope::Deposit(note.clone()));
    assert!(Envelope::decode(&body[..72]).is_err());
    let mut wrong = body.clone();
    wrong[0] = 0;
    assert!(Envelope::decode(&wrong).is_err());
    wrong[0] = 3;
    wrong.push(0);
    assert!(Envelope::decode(&wrong).is_err());
    let opening = restored.open_credit(&note).context("missing credit")?;
    assert!(Wallet::new().incoming_view().open_credit(&note).is_none());
    let mut changed = note.clone();
    changed.memo = second.memo.clone();
    assert!(restored.open_credit(&changed).is_none());
    changed = note.clone();
    changed.sats += 1;
    assert!(restored.open_credit(&changed).is_none());
    let encrypted = wallet.encrypt_credit(note.sats, opening.blinding)?;
    assert_eq!(encrypted.encode()?.len(), 1209);
    assert_eq!(encrypted.note()?.commitment, note.note()?.commitment);
    assert_eq!(restored.open_credit(&encrypted), Some(opening));
    let mut ledger = Ledger::open(OutPoint::null(), note, schedule()?)?;
    ledger.apply_at(1, &Envelope::Deposit(second))?;
    assert_eq!(restored.history(&ledger)?.len(), 2);
    let spend = Wallet::from_backup(&Backup::new(&wallet.backup()[..])?)?;
    assert_eq!(spend.scan(&ledger)?.balance()?, 120_000);
    Ok(())
}

#[test]
fn a_payment_can_reduce_three_receipts_to_two_live_notes() -> Result<()> {
    let wallet = Wallet::new();
    let mut ledger = Ledger::open(OutPoint::null(), wallet.deposit(30_000)?, schedule()?)?;
    let budget = NoteBudget::WithChange(1_000);
    assert_eq!(
        wallet.scan(&ledger)?.select(budget, Inputs::Either)?.len(),
        1
    );
    for value in [10_000, 20_000] {
        ledger.apply_at(1, &Envelope::Deposit(wallet.deposit(value)?))?;
    }
    assert_eq!(
        wallet.scan(&ledger)?.select(budget, Inputs::Either)?.len(),
        2
    );
    assert_eq!(wallet.scan(&ledger)?.select(budget, Inputs::One)?.len(), 1);
    assert!(
        wallet
            .scan(&ledger)?
            .select(NoteBudget::Exact(10_000), Inputs::Two)
            .is_err()
    );
    assert!(
        wallet
            .scan(&ledger)?
            .select(NoteBudget::Exact(50_000), Inputs::One)
            .is_err()
    );
    assert_eq!(
        wallet
            .scan(&ledger)?
            .select(NoteBudget::Exact(50_000), Inputs::Two)?
            .len(),
        2
    );
    assert_eq!(
        wallet
            .scan(&ledger)?
            .select(NoteBudget::Exact(10_000), Inputs::Either)?
            .len(),
        1
    );
    assert!(
        wallet
            .scan(&ledger)?
            .select(NoteBudget::Exact(60_000), Inputs::Either)
            .is_err()
    );
    Ok(())
}

#[test]
fn a_pair_needs_exact_inputs_and_delivers_separate_memos() -> Result<()> {
    let payer = Wallet::new();
    let a = Wallet::new();
    let b = Wallet::new();
    let mut ledger = Ledger::open(OutPoint::null(), payer.deposit(30_000)?, schedule()?)?;
    for value in [10_000, 40_000, 20_000] {
        ledger.apply_at(1, &Envelope::Deposit(payer.deposit(value)?))?;
    }
    let orders = [
        (a.delivery(Some(("text/plain", b"one"))), 15_000),
        (b.delivery(Some(("text/plain", b"two"))), 35_000),
    ];
    let budget = NoteBudget::for_payments(&orders, 0)?;
    assert!(
        payer
            .scan(&ledger)?
            .notes
            .iter()
            .all(|n| budget.change(n.value).is_err())
    );
    let inputs = payer.scan(&ledger)?.select(budget, Inputs::Either)?;
    assert_eq!(inputs.iter().map(|i| i.value).sum::<u64>(), 50_000);
    assert!(payer.payment_outputs(&orders, 50_001, 0).is_err());
    for invalid in [&payer, &a] {
        assert!(
            payer
                .payment_outputs(
                    &[(a.delivery(None), 15_000), (invalid.delivery(None), 35_000)],
                    50_000,
                    0
                )
                .is_err()
        );
    }
    let outputs = payer.payment_outputs(&orders, 50_000, 0)?;
    assert_eq!(outputs.len(), 2);
    for ((_, note), (who, amount, content)) in outputs
        .iter()
        .zip([(&a, 15_000, b"one"), (&b, 35_000, b"two")])
    {
        let opened = open_note(&who.cold_decap_key(), &note.commitment, &note.memo)
            .context("missing memo")?;
        assert_eq!(opened.value, amount);
        assert_eq!(opened.payload, content.as_slice());
        assert!(open_note(&payer.cold_decap_key(), &note.commitment, &note.memo).is_none());
    }
    Ok(())
}

#[test]
fn payment_change_uses_a_single_capsule_and_two_viewing_keys() -> Result<()> {
    use crate::memo::recovery::Backup;
    let sender = Wallet::new();
    let recipient = Wallet::new();
    let other = Wallet::new();
    let orders = [(recipient.with_change(), 13_500)];
    let (_, notes) = Wallet::outputs(sender.payment_outputs(&orders, 22_000, 90)?);
    let body = SpendBody {
        anchor: 1,
        nullifier: [9; 32],
        second_nullifier: None,
        fee: 90,
        payout: None,
        notes,
    };
    assert_eq!(body.notes.len(), 2);
    assert!(body.notes.iter().all(|n| n.memo.wire_len() == 624));
    let bytes = body.encode()?;
    let mut wire = bytes.as_slice();
    let decoded = SpendBody::decode(&mut wire)?;
    assert!(wire.is_empty());
    assert_eq!(body, decoded);
    let read = |wallet: &Wallet, spend: &SpendBody| -> Result<Vec<u64>> {
        let view =
            IncomingView::from_backup(&Backup::new(&wallet.incoming_view().export_secret()?)?)?;
        Ok(spend
            .deliveries()?
            .iter()
            .filter_map(|n| view.open(n))
            .map(|o| o.value)
            .collect())
    };
    assert_eq!(read(&sender, &decoded)?, [8410]);
    assert_eq!(read(&recipient, &decoded)?, [13500]);
    assert!(read(&other, &decoded)?.is_empty());
    for i in 0..2 {
        let mut altered = decoded.clone();
        altered.notes[i].memo.0[0] ^= 1;
        assert!(read(&sender, &altered)?.is_empty());
        assert!(read(&recipient, &altered)?.is_empty());
    }
    let mut reversed = decoded.clone();
    reversed.notes.reverse();
    assert!(reversed.encode().is_err());
    assert!(reversed.deliveries().is_err());
    reversed.notes.pop();
    assert!(reversed.encode().is_err());
    let mut short = &bytes[..bytes.len() - 1];
    assert!(SpendBody::decode(&mut short).is_err());
    assert!(sender.payment_outputs(&orders, 13_590, 90).is_err());
    let two = [
        (recipient.with_change(), 13_500),
        (other.delivery(None), 8_410),
    ];
    assert!(sender.payment_outputs(&two, 22_000, 90).is_err());
    Ok(())
}
