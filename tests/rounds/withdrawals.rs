use super::*;
use crate::chain::schedule;
use bitcoin::OutPoint;

#[test]
fn balance_three_receipts_and_restore_stable_slots() -> Result<()> {
    let wallet = Wallet::new();
    let mut ledger = Ledger::open(OutPoint::null(), wallet.deposit(130_000)?, schedule()?)?;
    for sats in [400_000, 270_000] {
        ledger.apply_at(1, &Envelope::Deposit(wallet.deposit(sats)?))?;
    }
    let group = wallet.scan(&ledger)?.withdrawals()?;
    assert_eq!(group.amounts(), [400_000, 400_000]);
    assert_eq!(group.groups[0].len(), 1);
    assert_eq!(group.groups[1].len(), 2);
    let restored = Wallet::restore(wallet.backup());
    let again = restored.scan(&ledger)?.withdrawals()?;
    assert_eq!(group.amounts(), again.amounts());
    for (a, b) in group.groups.iter().zip(again.groups) {
        assert!(
            a.iter()
                .map(|n| n.blinding)
                .eq(b.iter().map(|n| n.blinding))
        );
    }
    assert!(group.prove(&restored, &ledger, 2, [1; 32]).is_err());
    Ok(())
}

#[test]
fn choose_the_single_note_that_fits_the_other_wallets() -> Result<()> {
    let wallet = Wallet::new();
    let mut ledger = Ledger::open(OutPoint::null(), wallet.deposit(20_000)?, schedule()?)?;
    for sats in [30_000, 40_000] {
        ledger.apply_at(1, &Envelope::Deposit(wallet.deposit(sats)?))?;
    }
    let minimum = crate::visibility::MinimumGroupSizes {
        deposits: 1,
        transfers: 1,
        withdrawals: 2,
    };
    let inbox = wallet.scan(&ledger)?;
    // Seven notes and five payouts require three singles and two pairs.
    // Every single needs the same amount, as does every pair. A wallet
    // that minimized variance first would reserve the wrong single.
    let even = inbox.withdrawals()?;
    assert_eq!(even.amounts(), [40_000, 50_000]);
    assert!(
        minimum
            .closing(7, 4, 5, 200_000, even.classes(), 1)
            .is_err()
    );
    let choose = |principal, others| {
        inbox.select_withdrawals(|classes| {
            minimum.closing(7, 4, 5, principal, classes.iter().copied(), others)
        })
    };
    let recovered = Wallet::restore(wallet.backup()).scan(&ledger)?;
    for (principal, single) in [(200_000, 20_000), (210_000, 30_000), (220_000, 40_000)] {
        let chosen = choose(principal, 1)?;
        assert_eq!(chosen.amounts(), [single, 90_000 - single]);
        let mut payouts = [
            Payout {
                sats: single,
                recipient: [1; 32],
            },
            Payout {
                sats: 90_000 - single,
                recipient: [2; 32],
            },
        ];
        let replay = recovered.restore_withdrawals(&payouts)?;
        payouts[0].sats += 1;
        assert!(recovered.restore_withdrawals(&payouts).is_err());
        for (a, b) in chosen.groups.iter().zip(&replay.groups) {
            assert!(
                a.iter()
                    .map(|n| n.blinding)
                    .eq(b.iter().map(|n| n.blinding))
            );
        }
    }
    assert!(choose(200_001, 1).is_err());
    assert!(choose(200_000, 2).is_err());
    Ok(())
}

#[test]
fn pair_tiny_receipts_without_dropping_sats_or_duplicating_inputs() -> Result<()> {
    for n in 0..=32 {
        let mut values = vec![1; n / 2];
        values.resize(n, 50_000);
        let (indices, amounts) = partition(&values, |_| Ok(()))?;
        assert_eq!(amounts.len(), n.div_ceil(2));
        assert_eq!(amounts.iter().sum::<u64>(), values.iter().sum::<u64>());
        let mut flat = indices.into_iter().flatten().collect::<Vec<_>>();
        flat.sort_unstable();
        assert!(flat.into_iter().eq(0..n));
        assert!(amounts.iter().all(|&value| check_collection(value).is_ok()));
    }
    assert!(partition(&[1, 2, 50_000], |_| Ok(())).is_err());
    assert!(partition(&[u64::MAX, 1], |_| Ok(())).is_err());
    Ok(())
}
