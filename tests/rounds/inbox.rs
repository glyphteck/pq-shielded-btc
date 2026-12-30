use super::*;
use bitcoin::OutPoint;
use glyphteck_regtest::spending;

fn order(to: &Address, lines: &[u64]) -> Order {
    Order {
        address: to.clone(),
        payments_sats: lines.to_vec(),
    }
}

#[test]
fn inbox_matching_counts_exclude_change_and_all_of_our_outputs() -> Result<()> {
    let person = |outputs: Vec<Vec<u64>>| Recipient { outputs };
    let first = || person(vec![vec![15_000, 25_000], vec![40_000]]);
    let other = || person(vec![vec![40_000]]);
    check_allocations(&[first(), other()], 1)?;
    check_allocations(&[other(), first()], 1)?;
    check_allocations(&[first()], 0)?;
    assert!(check_allocations(&[first()], 1).is_err());
    assert!(check_allocations(&[first(), other()], 2).is_err());
    assert!(check_allocations(&[first(), person(vec![vec![80_000]])], 1).is_err());
    assert!(check_allocations(&[first(), person(vec![])], 0).is_err());
    assert!(check_allocations(&[person(vec![vec![0]])], 0).is_err());
    assert!(check_allocations(&[person(vec![vec![40_000]; MAX_BATCH_SPENDS + 1])], 0).is_err());
    assert!(check_allocations(&[], 0).is_err());
    Ok(())
}

#[test]
fn inbox_quote_prices_the_same_outputs_without_keys() -> Result<()> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rounds/inbox.json");
    let cost = quote(&path)?;
    assert_eq!(cost.payouts_sats, [40_000; 3]);
    assert_eq!(cost.sealed_bytes, 3 * SEALED);
    assert_eq!(cost.collected_sats + cost.collection_fees_sats, 120_000);
    assert_eq!(
        cost.change_sats + cost.payment_fee_sats + 120_000,
        crate::plan::SUBSIDY
    );
    let recipients = [Recipient {
        outputs: vec![vec![40_000]; 3],
    }];
    assert_eq!(Budget::new(crate::plan::SUBSIDY, &recipients, 0)?, cost);
    assert!(Budget::new(crate::plan::SUBSIDY, &recipients, 1).is_err());
    let required = cost.payment_fee_sats + 120_000;
    assert!(Budget::new(required - 1, &recipients, 0).is_err());
    assert!(Budget::new(required + 500, &recipients, 0).is_err());
    Ok(())
}

#[test]
fn inbox_itemization_is_bound_to_one_output_and_padded() -> Result<()> {
    let recipient = Wallet::new();
    let address = Address::new(&recipient, [4; 32]);
    let next = Address::new(&recipient, [6; 32]);
    assert_ne!(address.inbox, next.inbox);
    assert_ne!(address.inbox, public_key(&recipient.cold_encap_key()));
    let restored = Wallet::restore(recipient.backup());
    assert_eq!(address.inbox, Address::new(&restored, [4; 32]).inbox);
    let recipient = restored;
    let coin = Coin {
        point: OutPoint::null(),
        output: pay([1; 32], 1_000_000),
    };
    let send = |lines: &[u64]| -> Result<Transaction> {
        Ok(spending(
            coin.point,
            outputs(&coin, &[order(&address, lines)], [5; 32])?,
        ))
    };
    let first = send(&[15_000, 25_000])?;
    let second = send(&[40_000])?;
    let many = send(&[1_250; MAX_BATCH_SPENDS])?;
    for other in [&second, &many] {
        assert_eq!(first.output[..2], other.output[..2]);
        assert_eq!(first.weight(), other.weight());
        assert_eq!(read_data(other)?.len(), SEALED);
        assert_ne!(read_data(&first)?, read_data(other)?);
    }
    assert_eq!(
        &**address.open(&recipient, &coin, &first)?,
        &[15_000, 25_000]
    );
    let found = Payment {
        output: Coin::at(&first, 0)?,
        tx: first.clone().into(),
        source: coin.clone(),
        confirmations: 1,
        fetched_blocks: 1,
    };
    assert!(found.itemization(&Wallet::new()).is_err());
    assert_eq!(found.coin().sats(), 40_000);
    assert_eq!(&**found.itemization(&recipient)?, &[15_000, 25_000]);
    assert_eq!(&**address.open(&recipient, &coin, &second)?, &[40_000]);
    assert!(address.open(&Wallet::new(), &coin, &first).is_err());
    let mut other = coin.clone();
    other.point.vout -= 1;
    assert!(address.open(&recipient, &other, &first).is_err());
    let mut altered = first.clone();
    altered.output[1] = pay([6; 32], altered.output[1].value.to_sat());
    assert!(address.open(&recipient, &coin, &altered).is_err());
    altered = first.clone();
    altered.output[0] = pay([4; 32], 41_000);
    assert!(address.open(&recipient, &coin, &altered).is_err());
    let mut corrupt = read_data(&first)?.to_vec();
    corrupt[0] ^= 1;
    altered = first.clone();
    altered.output[2] = crate::settlement::data(corrupt)?;
    assert!(address.open(&recipient, &coin, &altered).is_err());
    assert!(check(&coin, &first, &mut LockSet::default()).is_err());
    Ok(())
}

#[test]
fn inbox_requires_fresh_addresses_and_collectable_value() -> Result<()> {
    let recipient = Wallet::new();
    let coin = Coin {
        point: OutPoint::null(),
        output: pay([1; 32], 1_000_000),
    };
    let to = Address::new(&recipient, [2; 32]);
    for lines in [
        &[][..],
        &[0],
        &[1],
        &[u64::MAX],
        &[1, u64::MAX],
        &[1_000_000],
        &[5_000; MAX_BATCH_SPENDS + 1],
    ] {
        assert!(outputs(&coin, &[order(&to, lines)], [3; 32]).is_err());
    }
    for key in [[1; 32], [2; 32]] {
        assert!(outputs(&coin, &[order(&to, &[10_000])], key).is_err());
    }
    assert!(
        outputs(
            &coin,
            &[order(&Address::new(&recipient, [1; 32]), &[10_000])],
            [3; 32]
        )
        .is_err()
    );
    assert!(outputs(&coin, &[], [3; 32]).is_err());
    assert!(
        outputs(
            &coin,
            &[order(&to, &[10_000]), order(&to, &[30_000])],
            [3; 32]
        )
        .is_err()
    );
    let other = Wallet::new();
    let same_script = Address::new(&other, to.payout);
    assert!(
        outputs(
            &coin,
            &[order(&to, &[10_000]), order(&same_script, &[30_000])],
            [3; 32]
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn inbox_recipients_recover_separate_statements_with_unmarked_change() -> Result<()> {
    let alice = Wallet::new();
    let bob = Wallet::new();
    let first = Address::new(&alice, [2; 32]);
    let second = Address::new(&bob, [4; 32]);
    let mut coin = Coin {
        point: OutPoint::null(),
        output: pay([1; 32], 1_000_000),
    };
    let orders = [order(&second, &[40_000]), order(&first, &[15_000, 25_000])];
    // Make change exactly the same value and the middle script. The
    // other orders are in reverse script order. No slot has a preset role.
    let fee = crate::pqsb::fee(&outputs(&coin, &orders, [3; 32])?);
    coin.output = pay([1; 32], 120_000 + fee);
    let tx = spending(coin.point, outputs(&coin, &orders, [3; 32])?);
    let (all, body) = fields(&tx)?;
    let owners = [
        Recipient {
            outputs: vec![vec![15_000, 25_000]],
        },
        Recipient {
            outputs: vec![vec![40_000]],
        },
    ];
    let cost = Budget::new(coin.sats(), &owners, 1)?;
    assert_eq!(cost.change_sats, 40_000);
    assert_eq!(cost.payment_fee_sats, fee);
    assert_eq!(cost.sealed_bytes, body.len());
    assert!(Budget::new(coin.sats(), &owners, 2).is_err());
    let received = Payment {
        output: Coin::at(&tx, 0)?,
        confirmations: 1,
        fetched_blocks: 2,
        source: coin.clone(),
        tx: tx.clone().into(),
    };
    assert_eq!(received.minimum_other_payouts(&[first.payout])?, 1);
    assert_eq!(
        received.minimum_other_payouts(&[first.payout, second.payout])?,
        0
    );
    assert!(received.minimum_other_payouts(&[second.payout]).is_err());
    assert_eq!(
        all,
        &[
            pay([2; 32], 40_000),
            pay([3; 32], 40_000),
            pay([4; 32], 40_000)
        ]
    );
    assert_eq!(body.len(), 2 * SEALED);
    assert_eq!(&**first.open(&alice, &coin, &tx)?, &[15_000, 25_000]);
    assert_eq!(&**second.open(&bob, &coin, &tx)?, &[40_000]);
    assert!(second.open(&alice, &coin, &tx).is_err());
    assert!(first.open(&bob, &coin, &tx).is_err());
    let mut changed = tx.clone();
    changed.output[2] = pay([5; 32], 40_000);
    assert!(first.open(&alice, &coin, &changed).is_err());
    let mut swapped = tx.clone();
    swapped.output.swap(0, 1);
    assert!(first.open(&alice, &coin, &swapped).is_err());
    let mut repeated = tx.clone();
    repeated.output[3] = crate::settlement::data(body[..SEALED].repeat(2))?;
    assert!(fields(&repeated).is_err());
    Ok(())
}

#[test]
fn inbox_maximum_size_stays_inside_one_stock_transaction() -> Result<()> {
    let wallet = Wallet::new();
    let sats = bitcoin::Amount::MAX_MONEY.to_sat();
    let coin = Coin {
        point: OutPoint::null(),
        output: pay([0; 32], sats),
    };
    let orders: Vec<_> = (1..=MAX_BATCH_SPENDS)
        .map(|n| {
            order(
                &Address::new(&wallet, [n as u8; 32]),
                &[sats / 2048; MAX_BATCH_SPENDS],
            )
        })
        .collect();
    let tx = spending(coin.point, outputs(&coin, &orders, [255; 32])?);
    let (all, body) = fields(&tx)?;
    assert_eq!(all.len(), MAX_BATCH_SPENDS + 1);
    assert_eq!(body.len(), MAX_BATCH_SPENDS * SEALED);
    assert!(crate::pqsb::fee(&tx.output) / crate::pqsb::RATE <= 100_000);
    assert_eq!(
        *orders[0].address.open(&wallet, &coin, &tx)?,
        orders[0].payments_sats
    );
    Ok(())
}
