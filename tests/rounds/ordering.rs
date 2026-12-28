use super::*;
use crate::{
    availability::Availability,
    ledger::Envelope,
    memo::recovery::Backup,
    verifier_schedule,
    wallet::{IncomingView, Wallet},
};
use bitcoin::OutPoint;

fn pos(index: u32) -> Position {
    Position { height: 3, index }
}

#[test]
fn a_tracking_grant_covers_its_original_receipts_and_no_new_ones() -> Result<()> {
    let owner = Wallet::new();
    let other = Wallet::new();
    let new_ledger = |first| Ledger::open(OutPoint::null(), first, verifier_schedule()?);
    let mut ledger = new_ledger(owner.deposit(90)?)?;
    let view = IncomingView::from_backup(&Backup::new(&owner.incoming_view().export_secret()?)?)?;
    let raw = owner.export_tracking(&ledger)?;
    let grant = Backup::new(&raw)?;
    let read = |ledger: &Ledger| view.tracked_balance(ledger, &grant);
    let original = read(&ledger)?;
    assert_eq!(
        (
            original.unspent_note_sats,
            original.unspent_notes,
            original.spent_notes
        ),
        (90, 1, 0)
    );
    assert!(IncomingView::from_backup(&grant).is_err());
    assert!(
        other
            .incoming_view()
            .tracked_balance(&ledger, &grant)
            .is_err()
    );
    assert!(read(&new_ledger(owner.deposit(90)?)?).is_err());
    assert!(
        view.tracked_balance(&ledger, &Backup::new(&raw[..raw.len() - 1])?)
            .is_err()
    );
    let mut wrong = raw.clone();
    wrong[..4].copy_from_slice(b"grm1");
    assert!(
        view.tracked_balance(&ledger, &Backup::new(&wrong)?)
            .is_err()
    );

    ledger.apply_at(1, &Envelope::Deposit(other.deposit(30)?))?;
    assert_eq!(read(&ledger)?, original);
    ledger.apply_at(2, &Envelope::Deposit(owner.deposit(40)?))?;
    assert!(read(&ledger).is_err());
    let refreshed = Backup::new(&owner.export_tracking(&ledger)?)?;
    assert_eq!(
        view.tracked_balance(&ledger, &refreshed)?.unspent_note_sats,
        130
    );
    Ok(())
}

#[test]
#[ignore = "creates fresh payment proofs for independent publishers"]
fn independent_publishers_and_read_only_balances() -> Result<()> {
    let [alice, bob, charlie, dana] = std::array::from_fn(|_| Wallet::new());
    let first = alice.deposit(90)?;
    let second = Envelope::Deposit(bob.deposit(80)?);
    let new_book = |limit| -> Result<PaymentBook> {
        let mut ledger = Ledger::open(OutPoint::null(), first.clone(), verifier_schedule()?)?;
        ledger.apply_at(1, &second)?;
        Ok(PaymentBook::new(
            ledger,
            Position {
                height: 1,
                index: 2,
            },
            limit,
        ))
    };
    let mut book = new_book(1)?;
    let watch = IncomingView::from_backup(&Backup::new(&alice.incoming_view().export_secret()?)?)?;
    let grant = Backup::new(&alice.export_tracking(book.ledger())?)?;
    let balance = watch.tracked_balance(book.ledger(), &grant)?;
    assert_eq!(
        (
            balance.unspent_note_sats,
            balance.unspent_notes,
            balance.spent_notes
        ),
        (90, 1, 0)
    );
    assert!(
        bob.incoming_view()
            .tracked_balance(book.ledger(), &grant)
            .is_err()
    );
    let prove = |wallet: &Wallet, x, y| {
        PaymentWindow::new(vec![wallet.pay(
            book.ledger(),
            &[(charlie.delivery(None), x), (dana.delivery(None), y)],
        )?])
    };
    // Both publishers prepare their payments before either confirms.
    let a = prove(&alice, 40, 50)?;
    let b = prove(&bob, 50, 30)?;
    let parts = Availability::DetachedProofs.publish(&b)?;
    let shards = parts.shards()?;
    let b = Availability::DetachedProofs.recover(&parts.on_chain, &shards[0], &shards[2])?;
    book.accept(pos(1), &a)?;
    let grant_c = Backup::new(&charlie.export_tracking(book.ledger())?)?;
    let bind = book.ledger().pool();
    let root = book.ledger().tree().root();
    assert!(book.accept(pos(1), &b).is_err());
    assert!(book.accept(pos(2), &a).is_err());
    assert_eq!(
        (
            book.tip(),
            book.ledger().pool(),
            book.ledger().tree().root()
        ),
        (pos(1), bind, root)
    );
    let mut serial = new_book(0)?;
    serial.accept(pos(1), &a)?;
    assert!(serial.accept(pos(2), &b).is_err());
    assert!(b.apply(&mut serial.ledger, 3).is_err());
    book.accept(pos(2), &b)?;
    assert_eq!(book.ledger().spent_count(), 2);
    assert!(
        book.accept(pos(3), &a)
            .unwrap_err()
            .to_string()
            .contains("unavailable payment anchor")
    );
    assert_eq!(charlie.scan(book.ledger())?.balance()?, 90);
    assert_eq!(dana.scan(book.ledger())?.balance()?, 80);
    let spent = watch.tracked_balance(book.ledger(), &grant)?;
    assert_eq!((spent.unspent_note_sats, spent.spent_notes), (0, 1));
    assert!(
        charlie
            .incoming_view()
            .tracked_balance(book.ledger(), &grant_c)
            .is_err()
    );

    // A new proof from this particular branch must not move to a fork
    // that accepted the same two payments in the opposite order.
    let forward = PaymentWindow::new(vec![
        dana.pay(book.ledger(), &[(alice.delivery(None), 60)])?,
    ])?;
    let mut fork = new_book(1)?;
    fork.accept(pos(1), &b)?;
    assert_eq!(watch.tracked_balance(fork.ledger(), &grant)?, balance);
    assert!(
        charlie
            .incoming_view()
            .tracked_balance(fork.ledger(), &grant_c)
            .is_err()
    );
    fork.accept(pos(2), &a)?;
    assert_ne!(fork.ledger().pool(), book.ledger().pool());
    assert!(fork.accept(pos(3), &forward).is_err());
    book.accept(pos(3), &forward)?;
    assert!(watch.tracked_balance(book.ledger(), &grant).is_err());
    let renewed = Backup::new(&alice.export_tracking(book.ledger())?)?;
    let current = watch.tracked_balance(book.ledger(), &renewed)?;
    assert_eq!(
        current.unspent_note_sats,
        alice.scan(book.ledger())?.balance()?
    );
    assert_eq!(current.unspent_note_sats, 60);
    assert!(watch.tracked_balance(fork.ledger(), &renewed).is_err());
    assert_eq!(dana.scan(book.ledger())?.balance()?, 20);
    Ok(())
}
