use super::*;

#[test]
fn restarting_preparation_skips_only_finished_rejections() -> Result<()> {
    use crate::pqsb::pay;
    use bitcoin::OutPoint;
    let home = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = home.join(format!("readiness-{}", std::process::id()));
    let coins = (0..8)
        .map(|i| Coin {
            point: OutPoint {
                vout: i,
                ..OutPoint::null()
            },
            output: pay([i as u8; 32], 100_000),
        })
        .collect::<Vec<_>>();
    let outputs = [pay([13; 32], 780_000)];
    let first = 500_000_000;
    let limit = NonZeroU32::new(2).unwrap();
    let mut calls = vec![];
    // One full rejection and then an interrupted request. Neither one
    // gives the coordinator any signature or future signing authority.
    let result = Store::session("readiness", &path, |store| {
        prepare(store, &coins, &outputs, limit, |i, _, tx| {
            let at = tx.lock_time.to_consensus_u32();
            calls.push((at, i));
            if at == first + 1 {
                anyhow::bail!("interrupted");
            }
            Ok((i < 2).then_some(i as u32))
        })
    });
    assert_eq!(result.unwrap_err().to_string(), "interrupted");
    assert_eq!(calls, [(first, 0), (first, 1), (first, 2), (first + 1, 0)]);
    Store::run("readiness", &path, |store| {
        let mut again = |i: usize, _: &Coin, tx: &Transaction| {
            assert_eq!(tx.lock_time.to_consensus_u32(), first + 1);
            assert_eq!(tx.input[0].sequence, Sequence::MAX);
            calls.push((first + 1, i));
            Ok(Some(i as u32))
        };
        let chosen = prepare(store, &coins, &outputs, limit, &mut again)?;
        assert_eq!(chosen.len(), coins.len());
        assert!(chosen.iter().all(|tx| tx.input[0].witness.is_empty()));
        assert_eq!(prepare(store, &coins, &outputs, limit, &mut again)?, chosen);
        assert_eq!(calls.len(), 4 + 2 * coins.len());
        assert!(prepare(store, &coins, &outputs, limit, |_, _, _| Ok(None)).is_err());
        assert!(prepare(store, &coins, &outputs, limit, |_, _, _| Ok(Some(19))).is_err());
        let changed = [pay([14; 32], 780_000)];
        assert!(
            prepare(store, &coins, &changed, limit, |_, _, _| panic!(
                "changed payment"
            ))
            .is_err()
        );
        assert!(
            prepare(store, &coins[..7], &outputs, limit, |_, _, _| panic!(
                "changed roster"
            ))
            .is_err()
        );
        Ok(())
    })
}

#[test]
fn a_work_limit_counts_only_new_drafts_and_can_finish_on_the_last_one() -> Result<()> {
    use crate::pqsb::pay;
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("budget-{}", std::process::id()));
    let coins = [Coin {
        point: bitcoin::OutPoint::null(),
        output: pay([1; 32], 100_000),
    }];
    let outputs = [pay([2; 32], 96_000)];
    let mut visited = vec![];
    for (limit, end) in [(2, 2), (1, 3)] {
        let paused = Store::session("drafts", &path, |store| {
            prepare(
                store,
                &coins,
                &outputs,
                NonZeroU32::new(limit).unwrap(),
                |_, _, tx| {
                    visited.push(draft_number(tx.lock_time)?);
                    Ok(None)
                },
            )
        });
        ensure!(
            paused
                .unwrap_err()
                .to_string()
                .contains(&format!("paused after draft {end}."))
        );
        assert_eq!(visited, (1..=end).collect::<Vec<_>>());
    }
    Store::run("drafts", &path, |store| {
        let mut accept = |_: usize, _: &Coin, tx: &Transaction| {
            visited.push(draft_number(tx.lock_time)?);
            Ok(Some(27))
        };
        let drafts = prepare(store, &coins, &outputs, NonZeroU32::MIN, &mut accept)?;
        assert_eq!(draft_number(drafts[0].lock_time)?, 4);
        assert_eq!(drafts[0].input[0].sequence, Sequence(27));
        assert!(drafts[0].input[0].witness.is_empty());
        // A cached success requires every participant to reopen its exact
        // draft. No fresh draft is selected if the wallet now disagrees.
        assert_eq!(
            drafts,
            prepare(store, &coins, &outputs, NonZeroU32::MIN, &mut accept)?
        );
        assert_eq!(visited, [1, 2, 3, 4, 4]);
        Ok(())
    })
}

#[test]
fn every_draft_is_retained_before_signing_and_every_signature_before_release() -> Result<()> {
    use std::cell::RefCell;
    let agreement = [42; 32];
    for missing in 0..8 {
        sign_together::<()>(
            8,
            agreement,
            |i| Ok(if i == missing { [0; 32] } else { agreement }),
            |_| panic!("signature before agreement"),
            |_| panic!("share before agreement"),
        )
        .expect_err("different agreement");
        sign_together::<()>(
            8,
            agreement,
            |i| {
                ensure!(i != missing, "lost a draft");
                Ok(agreement)
            },
            |_| panic!("signature with missing draft"),
            |_| panic!("unapproved share"),
        )
        .expect_err("missing draft");
        sign_together::<()>(
            8,
            agreement,
            |_| Ok(agreement),
            |i| {
                ensure!(i != missing, "interrupted signature");
                Ok(())
            },
            |_| panic!("partial handoff"),
        )
        .expect_err("missing signature");
    }
    let trace = RefCell::new(Vec::new());
    let shares = sign_together(
        8,
        agreement,
        |i| {
            trace.borrow_mut().push(i);
            Ok(agreement)
        },
        |i| {
            trace.borrow_mut().push(8 + i);
            Ok(())
        },
        |i| {
            trace.borrow_mut().push(16 + i);
            Ok(i)
        },
    )?;
    assert_eq!(trace.into_inner(), (0..24).collect::<Vec<_>>());
    assert_eq!(shares, (0..8).collect::<Vec<_>>());
    Ok(())
}

#[test]
fn only_real_submissions_count_after_the_shuffle() -> Result<()> {
    check_count(vec![vec![0], vec![1], vec![0]], 1)?;
    assert!(check_count(vec![vec![1], vec![1]], 1).is_err());
    assert!(check_count(vec![vec![0]], 1).is_err());
    assert!(check_count(vec![vec![1], vec![2]], 1).is_err());
    let cover = packet(&None::<()>, WALLET_PACKET)?;
    let real = packet(&Some(vec![7u8; 80]), WALLET_PACKET)?;
    assert_eq!(real.len(), cover.len());
    let frames = [cover.clone(), real, cover.clone()]
        .into_iter()
        .map(unpack::<Option<Vec<u8>>>)
        .collect::<Result<_>>()?;
    assert_eq!(real_submissions(frames, 1)?, [vec![7u8; 80]]);
    assert!(unpack::<Option<Contribution>>(cover)?.is_none());
    assert!(real_submissions(vec![None::<u8>, None], 1).is_err());
    assert!(real_submissions(vec![Some(1), Some(2)], 1).is_err());
    assert_eq!(
        real_submissions(vec![None, Some(1), Some(2), Some(3), Some(4)], 4)?,
        [1, 2, 3, 4]
    );
    Ok(())
}

#[test]
fn one_signed_copy_suffices_and_each_wallet_gets_an_attempt() -> Result<()> {
    let mut attempts = Vec::new();
    let holder = handoff(3, |i| {
        attempts.push(i);
        ensure!(i == 1, "wallet unavailable");
        Ok(())
    })?;
    assert_eq!(holder, 1);
    assert_eq!(attempts, [0, 1, 2]);
    assert!(handoff(3, |_| anyhow::bail!("wallet unavailable")).is_err());
    Ok(())
}

/// Grouping is public, but never a second opportunity to spend notes from
/// the same anchor. Broken windows must not partly advance the ledger.
#[test]
fn one_window_uses_disjoint_ordered_groups_and_one_anchor() -> Result<()> {
    use crate::{
        chain::schedule,
        ledger::{Ledger, SealedNote},
        memo::{Memo, NoteSize},
        wallet::Wallet,
    };
    use bitcoin::OutPoint;
    let wallet = Wallet::new();
    let mut book = Ledger::open(OutPoint::null(), wallet.deposit(10_000)?, schedule()?)?;
    let original = book.tree().root();
    let sample = |n: u8, other: Option<u8>| {
        let note = |value| SealedNote {
            commitment: [value; 32],
            memo: Memo(vec![0; NoteSize::Payment.bytes()].into()),
        };
        Envelope::AggBatch {
            verifier_id: [0; 32],
            spends: vec![SpendBody {
                anchor: 1,
                nullifier: [n; 32],
                second_nullifier: other.map(|v| [v; 32]),
                notes: vec![note(n), note(n + 1)],
                payout: None,
                fee: 0,
            }],
            proof: vec![1],
        }
    };
    let valid_shape = vec![sample(1, None), sample(2, Some(3))];
    let frame = PaymentWindow::new(valid_shape.clone())?.encode()?;
    let window = PaymentWindow::decode(&frame)?;
    assert_eq!(window.len(), 2);
    assert!(PaymentWindow::decode(&[frame.as_slice(), &[0]].concat()).is_err());
    assert!(PaymentWindow::new(valid_shape.into_iter().rev().collect()).is_err());
    assert!(PaymentWindow::new(vec![sample(1, None), sample(2, None)]).is_err());
    let repeated = PaymentWindow::new(vec![sample(3, None), sample(2, Some(3))])?;
    let result = repeated.apply(&mut book, 1);
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("duplicate nullifier")
    );
    assert!(window.apply(&mut book, 1).is_err());
    assert_eq!(book.tree().root(), original);
    assert_eq!(book.spent_count(), 0);
    Ok(())
}

#[test]
#[ignore = "expensive. independently proves two different input counts in one payment window"]
fn mixed_input_payments_settle_together_or_not_at_all() -> Result<()> {
    use crate::{chain::schedule, ledger::Ledger, wallet::Wallet};
    use bitcoin::OutPoint;
    let a = Wallet::new();
    let b = Wallet::new();
    let c = Wallet::new();
    let mut ledger = Ledger::open(OutPoint::null(), a.deposit(30_000)?, schedule()?)?;
    ledger.apply_at(1, &Envelope::Deposit(a.deposit(24_000)?))?;
    ledger.apply_at(1, &Envelope::Deposit(b.deposit(51_000)?))?;
    let left = a.prove_local_transfer(&ledger, &[(c.delivery(None), 45_000)], 0)?;
    let right = b.prove_local_transfer(&ledger, &[(c.delivery(None), 9_000)], 0)?;
    assert!(left.0.second_nullifier.is_some() && right.0.second_nullifier.is_none());
    let packets = [left, right]
        .into_iter()
        .map(|leaf| {
            let frame = packet(&Some(Contribution::new(leaf)?), WALLET_PACKET)?;
            unpack::<Option<Contribution>>(frame)?
                .context("expected payment")?
                .unpack()
        })
        .collect::<Result<Vec<_>>>()?;
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("mixed-input-payments");
    Store::run("mixed", &path, |store| {
        let window = payment_window(store, 0, Root::Balanced, packets)?;
        let bytes = window.encode()?;
        let mut wrong = bytes.clone();
        *wrong.last_mut().unwrap() ^= 1;
        let root = ledger.tree().root();
        let pool = ledger.pool();
        assert!(
            PaymentWindow::decode(&wrong)?
                .apply(&mut ledger, 2)
                .is_err()
        );
        assert_eq!(ledger.tree().root(), root);
        assert_eq!(ledger.pool(), pool);
        assert_eq!(ledger.spent_count(), 0);
        PaymentWindow::decode(&bytes)?.apply(&mut ledger, 2)?;
        assert_eq!(ledger.spent_count(), 3);
        assert_eq!(ledger.tree().len(), 7);
        assert_eq!(a.scan(&ledger)?.balance()?, 9_000);
        assert_eq!(b.scan(&ledger)?.balance()?, 42_000);
        assert_eq!(c.scan(&ledger)?.balance()?, 54_000);
        assert!(window.apply(&mut ledger, 2).is_err());
        Ok(())
    })
}

#[test]
fn recorded_collections_and_cover_use_the_same_small_frame() -> Result<()> {
    for (name, _, _) in crate::recordings::RECORDINGS {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("fixtures/{name}.json"));
        let round = crate::StockRound::read(path)?;
        let blocks = crate::chain::Chain::decode(&round.blocks)?;
        let (_, sweeps) = crate::recordings::collections(&blocks)?;
        let scripts = round
            .unspent_scripts
            .iter()
            .map(|raw| hex::decode(raw).map(ScriptBuf::from_bytes))
            .collect::<Result<Vec<_>, _>>()?;
        for tx in sweeps {
            let script = scripts
                .iter()
                .find(|s| s.to_p2wsh() == tx.output[0].script_pubkey)
                .context("missing collection script")?;
            let messages = covered(&[Collection::new(tx, script.clone())], 3)?;
            let mut real = 0;
            for frame in messages {
                assert_eq!(frame.len(), Collection::WIDTH);
                if let Some(c) = unpack::<Option<Collection>>(frame)? {
                    let (paid, key) = c.read()?;
                    assert_eq!((&paid, &key), (tx, script));
                    real += 1;
                }
            }
            assert_eq!(real, 1);
            let idle = covered::<Collection>(&[], 3)?;
            assert!(idle.iter().all(|frame| frame.len() == Collection::WIDTH));
            for frame in idle {
                assert!(unpack::<Option<Collection>>(frame)?.is_none());
            }
        }
    }
    Ok(())
}

#[test]
fn each_withdrawal_and_cover_has_its_own_fixed_width_envelope() -> Result<()> {
    let real = [vec![1u8; 32], vec![2; 46], vec![3; 10]];
    for n in 0..=real.len() {
        let mut slots = covered(&real[..n], 4)?;
        let mut found = vec![];
        for _ in 0..4 {
            let message = take_frame(&mut slots)?;
            assert_eq!(message.len(), WALLET_PACKET);
            if let Some(item) = unpack::<Option<Vec<u8>>>(message)? {
                found.push(item);
            }
        }
        assert!(take_frame(&mut slots).is_err());
        found.sort();
        assert_eq!(found, real[..n]);
    }
    assert!(covered(&real, 2).is_err());
    Ok(())
}
