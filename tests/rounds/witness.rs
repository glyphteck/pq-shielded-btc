//! Ordinary publication tests treat proofs as opaque bytes. Only the
//! explicit, ignored regtest exercises use a node and disposable keys.
use super::*;
use bitcoin::{Amount, Txid, Witness, hashes::Hash as _};
use glyphteck_regtest::spending;

fn publication() -> Result<(WitnessPlan, Vec<Transaction>, Vec<Transaction>)> {
    let recording = StockRound::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/regtest.json"
    ))?;
    build(WitnessPlan::from_recording(&recording)?)
}

fn build(plan: WitnessPlan) -> Result<(WitnessPlan, Vec<Transaction>, Vec<Transaction>)> {
    let mut parents = Vec::new();
    for i in 0..plan.funders() {
        let key = |slot: usize| [u8::try_from(i * 3 + slot).unwrap(); 32];
        let source = Coin {
            point: OutPoint::new(Txid::all_zeros(), i as u32),
            output: pay(key(0), 1_000_000 + plan.cost_per_funder()?),
        };
        let service = plan.terms.layout.publisher().paid().then(|| key(2));
        let outputs = plan.parent_outputs(i, &source, pay(key(1), 1_000_000), service)?;
        let wrong = service.is_none().then(|| key(2));
        assert!(
            plan.parent_outputs(i, &source, pay(key(1), 1_000_000), wrong)
                .is_err()
        );
        parents.push(spending(source.point, outputs));
        assert!(
            plan.parent_outputs(i, &source, pay(key(1), 999_999), service)
                .is_err()
        );
        assert!(
            plan.parent_outputs(i, &source, pay(key(1), 1_000_000), Some(key(1)))
                .is_err()
        );
    }
    let reveals = plan.reveals(&parents)?;
    Ok((plan, parents, reveals))
}

#[test]
fn tight_padding_uses_the_fee_to_identify_each_width() -> Result<()> {
    for carrier in [Carrier::P2wsh, Carrier::Taproot] {
        for bytes in [
            1,
            512,
            513,
            1023,
            1025,
            3500,
            3536,
            3537,
            28 * 3536,
            28 * 3536 + 1,
            119624,
            378880,
            378881,
        ] {
            let layout = Padding::Tight.row(carrier, bytes, Publisher::Direct)?;
            let terms = Terms::new(1, 0, 1, layout)?;
            let capacity = terms.capacity();
            assert!((bytes..bytes.max(512) + 4 * layout.pieces()).contains(&capacity));
            if carrier == Carrier::P2wsh && bytes == 3536 {
                assert_eq!(layout.script_size(), 3600);
            }
            let payload = (0..capacity).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            let (plan, parents, reveals) = build(WitnessPlan::new(terms, payload.clone())?)?;
            assert_eq!(Layout::from_parent(&parents[0])?, layout);
            for (i, tx) in reveals.iter().enumerate() {
                assert_eq!(
                    layout.reveal_fee(terms.range(i)?.len())?,
                    tx.vsize() as u64 * RATE
                );
            }
            let mut wrong = parents[0].clone();
            wrong.output[1].value += Amount::from_sat(1);
            assert!(Layout::from_parent(&wrong).is_err());
            let all = [parents, reveals].concat();
            assert_eq!(WitnessPlan::read(terms, &all)?.bytes(), plan.bytes());
            assert_eq!(plan.bytes(), payload);
        }
    }
    let tight = Padding::Tight.row(Carrier::P2wsh, 119624, Publisher::Direct)?;
    let bucket = Padding::Bucket.row(Carrier::P2wsh, 119624, Publisher::Direct)?;
    assert_eq!((tight.pieces(), bucket.pieces()), (34, 35));
    assert!(tight.cost()? < bucket.cost()?);
    Ok(())
}

#[test]
fn self_publication_has_no_service_key_output_or_sweep() -> Result<()> {
    for carrier in [Carrier::P2wsh, Carrier::Taproot] {
        for bytes in [513, 120690, 378881] {
            let layout = Padding::Bucket.row(carrier, bytes, Publisher::Direct)?;
            let terms = Terms::new(2, 0, 2, layout)?;
            let paid = Padding::Bucket.row(carrier, bytes, Publisher::Service)?;
            assert_eq!(paid.cost()? - layout.cost()?, SERVICE + 43 * RATE);
            assert_eq!(terms.max_height(), terms.settled() + 2);
            let (plan, parents, reveals) =
                build(WitnessPlan::new(terms, vec![0x5a; terms.capacity()])?)?;
            for parent in &parents {
                assert!(candidate(parent));
                assert_eq!(Layout::from_parent(parent)?, layout);
                assert_eq!(parent.output.len(), layout.pieces() + 1);
                assert_eq!(parent.output[0].value.to_sat(), 1_000_000);
            }
            assert_eq!(reveals[0].input[0].previous_output.vout, 1);
            assert_eq!(
                WitnessPlan::from_spends(terms, &parents, reveals.iter())?.bytes(),
                plan.bytes()
            );
            let all = [parents, reveals].concat();
            assert_eq!(WitnessPlan::read(terms, &all)?.bytes(), plan.bytes());
            let wrong = Terms::new(2, 0, 2, paid)?;
            assert!(WitnessPlan::read(wrong, &all).is_err());
        }
    }
    Ok(())
}

#[test]
fn final_reveals_use_only_funded_pieces_in_each_row() -> Result<()> {
    for n in [1, COUNT - 1, COUNT, COUNT + 1, 2 * COUNT + 9] {
        let terms = Terms::new(3, 0, 3, crate::witness::Layout::p2wsh(n))?;
        let expected = (0..terms.capacity())
            .map(|i| (i % 239) as u8)
            .collect::<Vec<_>>();
        let (plan, parents, reveals) = build(WitnessPlan::new(terms, expected.clone())?)?;
        let mut next = 0;
        assert_eq!(reveals.len(), terms.funders * n.div_ceil(COUNT));
        for (order, tx) in reveals.iter().enumerate() {
            let range = terms.range(order)?;
            assert_eq!(range.start, next);
            next = range.end;
            let parent = &parents[order / terms.reveals_per_funder()];
            let coins = tx
                .input
                .iter()
                .map(|input| Coin::at(parent, input.previous_output.vout as usize))
                .collect::<Result<Vec<_>>>()?;
            let paid = verify_reveal(tx, &coins, order, terms)?;
            assert_eq!(paid, tx.vsize() as u64 * RATE);
            assert_eq!(paid, coins.iter().map(Coin::sats).sum::<u64>());
        }
        assert!(terms.range(reveals.len()).is_err());
        assert_eq!(next * PIECE, expected.len());
        let actual = WitnessPlan::from_spends(terms, &parents, reveals.iter().rev())?;
        assert_eq!(actual.bytes(), expected);
        assert_eq!(actual.digest(), plan.digest());
        let all = [parents, reveals].concat();
        assert_eq!(WitnessPlan::read(terms, &all)?.bytes(), expected);
    }
    assert!(Layout::p2wsh(COUNT + 1).cost()? < Layout::p2wsh(2 * COUNT).cost()?);
    Ok(())
}

#[test]
fn all_encrypted_bytes_round_trip_in_unordered_witnesses() -> Result<()> {
    let (plan, parents, mut reveals) = publication()?;
    assert_eq!(plan.bytes().len(), 588_000);
    assert_eq!(reveals.len(), 6);
    assert_eq!(
        parents
            .iter()
            .map(|p| p.output.len() - Publisher::Service.first())
            .sum::<usize>(),
        168
    );
    assert_eq!(
        parents.iter().map(|p| fee(&p.output)).sum::<u64>(),
        3 * 3_528 * RATE
    );
    assert!(reveals.iter().all(|t| {
        t.vsize() == 26_183
            && t.input
                .iter()
                .all(|i| i.witness.len() == 1 && i.witness[0].len() == 3_564)
    }));
    assert_eq!(
        (plan.cost_per_funder()? - SERVICE) * plan.funders() as u64,
        335_364
    );
    // A different claimant can split the reveals, add their own inputs and
    // direct a reward elsewhere. Only the committed scripts matter to recovery.
    let mut split = reveals[1].clone();
    split.input = reveals[1].input.split_off(11);
    split.input.reverse();
    split.output = vec![pay([91; 32], 2_000)];
    split.input.push(TxIn {
        previous_output: OutPoint::new(Txid::all_zeros(), 99),
        ..TxIn::default()
    });
    reveals.push(split);
    let Recovery::Complete(bytes) = recover(plan.digest(), &parents, reveals.iter().rev())? else {
        anyhow::bail!("incomplete publication")
    };
    assert_eq!(bytes, plan.bytes());
    Ok(())
}

#[test]
fn missing_conflicting_and_uncommitted_pieces_cannot_complete() -> Result<()> {
    let (plan, parents, mut txs) = publication()?;
    let first = txs[0].input.remove(0);
    let Recovery::Incomplete { missing } = recover(plan.digest(), &parents, &txs)? else {
        anyhow::bail!("incomplete transcript accepted")
    };
    assert_eq!(missing, [first.previous_output]);
    txs[0].input.push(first.clone());
    assert!(recover([89; 32], &parents, &txs).is_err());
    txs[0].input.push(first);
    assert!(recover(plan.digest(), &parents, &txs).is_err());
    txs[0].input.pop();
    let mut script = txs[0].input[0].witness[0].to_vec();
    script[500] ^= 1;
    txs[0].input[0].witness = Witness::from_slice(&[script]);
    assert!(recover(plan.digest(), &parents, &txs).is_err());
    let mut changed = parents;
    changed.swap(0, 1);
    assert!(plan.reveals(&changed).is_err());
    assert!(recover(plan.digest(), &changed, &txs).is_err());
    changed.swap(0, 1);
    changed[0].output[Publisher::Service.first()].value = Amount::from_sat(1_000_000);
    assert!(plan.reveals(&changed).is_err());
    Ok(())
}

#[test]
fn a_partial_reward_claim_only_removes_its_own_inputs() -> Result<()> {
    let terms = Terms::new(3, 0, 2, crate::witness::Layout::p2wsh(COUNT + 3))?;
    let bytes = (0..terms.capacity()).map(|i| (i % 251) as u8).collect();
    let (plan, parents, reveals) = build(WitnessPlan::new(terms, bytes)?)?;
    let empty = plan.remaining(&parents, std::iter::empty())?;
    assert!(empty.iter().map(|(tx, _)| tx).eq(&reveals));
    let mut independent = reveals[0].clone();
    independent.input.truncate(2);
    independent.input.push(reveals[3].input[1].clone());
    let published = [independent, reveals[2].clone()];
    let missing = plan.remaining(&parents, published.iter())?;
    assert_eq!(missing.len(), reveals.len() - 1);
    assert_eq!(missing[0].0.input, reveals[0].input[2..]);
    assert_eq!(missing[2].0.input.len(), 2);
    for (tx, paid) in &missing {
        let mut sum = 0;
        for input in &tx.input {
            let point = input.previous_output;
            let parent = parents
                .iter()
                .find(|tx| tx.compute_txid() == point.txid)
                .unwrap();
            ensure!(point.vout >= Publisher::Service.first() as u32);
            sum += parent.output[point.vout as usize].value.to_sat();
        }
        assert_eq!(sum, *paid);
    }
    let all = published.iter().chain(missing.iter().map(|(tx, _)| tx));
    assert!(plan.remaining(&parents, all.clone())?.is_empty());
    assert!(
        matches!(recover(plan.digest(), &parents, all)?, Recovery::Complete(b) if b == plan.bytes())
    );
    Ok(())
}

#[test]
fn data_only_taproot_never_moves_the_money_to_a_key_path() -> Result<()> {
    for bytes in [
        1,
        512,
        513,
        127 * 512,
        128 * 512,
        148551,
        378880,
        378881,
        777777,
    ] {
        let layout = Padding::Bucket.row(Carrier::Taproot, bytes, Publisher::Service)?;
        let terms = Terms::new(2, 0, 2, layout)?;
        let payload = (0..terms.capacity())
            .map(|i| (i % 233) as u8)
            .collect::<Vec<_>>();
        let (plan, parents, mut reveals) = build(WitnessPlan::new(terms, payload.clone())?)?;
        for parent in &parents {
            assert_eq!(Layout::from_parent(parent)?, layout);
            assert!(
                parent.output[..Publisher::Service.first()]
                    .iter()
                    .all(|out| out.script_pubkey.is_p2wsh())
            );
            assert!(
                parent.output[Publisher::Service.first()..]
                    .iter()
                    .all(|out| out.script_pubkey.is_p2tr())
            );
        }
        for (index, tx) in reveals.iter().enumerate() {
            let parent = &parents[index / terms.reveals_per_funder()];
            let [entry] = tx.input.as_slice() else {
                anyhow::bail!("expected one opening")
            };
            let coin = Coin::at(parent, entry.previous_output.vout as usize)?;
            let paid = verify_reveal(tx, &[coin], index, terms)?;
            assert_eq!(paid, tx.vsize() as u64 * RATE);
            assert!(tx.weight().to_wu() <= 400000 && tx.vsize() + parent.vsize() <= 101000);
            assert_eq!(entry.witness.len(), 2);
            assert_eq!(entry.witness[1].len(), 33);
        }
        assert_eq!(
            WitnessPlan::from_spends(terms, &parents, reveals.iter().rev())?.bytes(),
            payload
        );
        let first = reveals.remove(0);
        assert_eq!(
            plan.remaining(&parents, reveals.iter())?,
            [(first.clone(), RATE * first.vsize() as u64)]
        );
        for i in [0, 1] {
            let mut changed = first.clone();
            let mut stack = changed.input[0].witness.to_vec();
            stack[i][1] ^= 1;
            changed.input[0].witness = Witness::from_slice(&stack);
            assert!(recover(plan.digest(), &parents, [&changed]).is_err());
        }
        let mut key = first;
        key.input[0].witness = Witness::from_slice(&[[0; 64]]);
        assert!(recover(plan.digest(), &parents, [&key]).is_err());
        let mut changed = parents;
        changed[0].output[Publisher::Service.first()].value += Amount::from_sat(1);
        assert!(Layout::from_parent(&changed[0]).is_err());
    }
    Ok(())
}
