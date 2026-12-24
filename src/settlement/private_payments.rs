//! Two alternate histories of one synthetic funding set. The payment routes
//! and proofs change. The six bitcoin payouts and publication size stay fixed.
//! No bitcoin inputs are signed. This tests accounting, not indistinguishability.
use super::{
    CAPACITY, DENOMINATION as EXIT, EXITS, PARTICIPANTS, PRINCIPAL, Row, bind, distribution, quote,
};
use crate::{
    agg::{LocalSpendProof, aggregate_tree},
    chain::{VERIFIER, schedule},
    clearing::{Transcript, apply_batch},
    ledger::{DepositBody, Envelope, Ledger, Payout, SpendBody, agg_verifier_id},
    memo::MEMO_BYTES,
    pqsb::pay,
    wallet::Wallet,
};
use anyhow::Result;
use bitcoin::{OutPoint, TxOut, Txid, hashes::Hash};
use glyphteck_regtest::Coin;

fn aggregate(mut leaves: Vec<(SpendBody, LocalSpendProof)>) -> Result<Envelope> {
    leaves.sort_by_key(|(s, _)| s.nullifier);
    let (spends, proofs): (Vec<_>, Vec<_>) = leaves.into_iter().unzip();
    assert!(
        spends
            .iter()
            .flat_map(|s| &s.notes)
            .all(|n| n.memo.wire_len() == MEMO_BYTES)
    );
    let bundle = aggregate_tree(&proofs)?;
    assert_eq!(bundle.verifier_bytes, VERIFIER);
    Ok(Envelope::AggBatch {
        verifier_id: agg_verifier_id(PARTICIPANTS, VERIFIER),
        spends,
        proof: bundle.proof_bytes,
    })
}

fn scenario(
    wallets: &[Wallet; EXITS],
    deposits: &[DepositBody],
    rows: &[Row],
    peers: [usize; PARTICIPANTS],
    destinations: [usize; PARTICIPANTS],
    first: [u64; PARTICIPANTS],
) -> Result<Vec<TxOut>> {
    let opening = || -> Result<Ledger> {
        let mut ledger = Ledger::open(rows[0].source.point, deposits[0].clone(), schedule()?)?;
        for body in &deposits[1..] {
            ledger.apply_at(1, &Envelope::Deposit(body.clone()))?;
        }
        Ok(ledger)
    };
    let mut book = opening()?;
    bind(&mut book, rows)?;
    let mut leaves = vec![];
    for i in 0..PARTICIPANTS {
        leaves.push(wallets[i].prove_local_transfer(
            &book,
            &wallets[peers[i]].delivery(None),
            first[i],
            0,
        )?);
    }
    let a = aggregate(leaves)?;
    apply_batch(&mut book, &a)?;
    let mut leaves = vec![];
    let mut expected = vec![vec![]; wallets.len()];
    for i in 0..PARTICIPANTS {
        let received = first[peers[i]];
        let change = PRINCIPAL - first[i];
        let mut notes = wallets[i].scan(&book)?.notes;
        notes.sort_by_key(|n| n.value);
        assert_eq!(
            notes.iter().map(|n| n.value).collect::<Vec<_>>(),
            [received, change]
        );
        // Spend the received note again. Keep both pieces of change private.
        let remainder = EXIT - change;
        let second = received - remainder;
        let to = destinations[i];
        leaves.push(wallets[i].prove_transfer_from(
            &book,
            &notes[0],
            &wallets[to].delivery(None),
            second,
            0,
        )?);
        expected[i].extend([change, remainder]);
        expected[to].push(second);
    }
    let b = aggregate(leaves)?;
    apply_batch(&mut book, &b)?;
    assert_eq!(book.tree().len(), 20);
    let mut exits = vec![];
    for (i, wallet) in wallets.iter().enumerate() {
        let mut received = wallet
            .scan(&book)?
            .notes
            .into_iter()
            .map(|n| n.value)
            .collect::<Vec<_>>();
        received.sort_unstable();
        expected[i].sort_unstable();
        assert_eq!(received, expected[i]);
        assert_eq!(received.len(), 2);
        let payout = Payout {
            sats: EXIT,
            recipient: [i as u8 + 1; 32],
        };
        exits.push(wallet.close(&book, payout)?);
    }
    let transcript = Transcript {
        batches: [a, b],
        claims: exits,
    };
    let parts = transcript.pack()?;
    assert_eq!(parts.bytes().len(), CAPACITY);
    let mut replay = opening()?;
    let payees = Transcript::read(&parts)?.apply(&mut replay, rows)?;
    assert_eq!(replay.balance(), 0);
    assert_eq!(replay.spent_count(), 20);
    let size = quote()?.reserve;
    let coins = rows
        .iter()
        .map(|row| Coin {
            point: OutPoint::new(Txid::from_byte_array(row.reserve), 0),
            output: pay(row.reserve, size),
        })
        .collect::<Vec<_>>();
    distribution(&parts, &coins, &payees)
}

#[test]
fn different_private_payments_same_six_public_withdrawals() -> Result<()> {
    let wallets = std::array::from_fn::<_, EXITS, _>(|_| Wallet::new());
    let deposits = wallets[..PARTICIPANTS]
        .iter()
        .map(|w| w.deposit(PRINCIPAL))
        .collect::<Result<Vec<_>>>()?;
    let size = quote()?.source;
    let rows = (0..PARTICIPANTS as u8)
        .map(|i| {
            let key = |n| [16 * (i + 1) + n; 32];
            Row {
                source: Coin {
                    point: OutPoint::new(Txid::from_byte_array(key(0)), 0),
                    output: pay(key(0), size),
                },
                reserve: key(1),
                transit: [key(2), key(3), key(4)],
                service: key(5),
            }
        })
        .collect::<Vec<_>>();
    let run =
        |peers, recipients, values| scenario(&wallets, &deposits, &rows, peers, recipients, values);
    let a = run(
        [2, 3, 0, 1],
        [4, 5, 4, 5],
        [1_700_003, 2_000_011, 1_650_009, 1_800_005],
    )?;
    let b = run(
        [3, 2, 1, 0],
        [5, 4, 4, 5],
        [1_500_001, 1_701_123, 1_965_431, 2_024_288],
    )?;
    assert_eq!(a.len(), EXITS + 1);
    assert_eq!(&a[..EXITS], &b[..EXITS]);
    // The data commitment authenticates each distinct history.
    assert_ne!(a[EXITS], b[EXITS]);
    Ok(())
}
