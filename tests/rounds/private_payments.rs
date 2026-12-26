//! Two alternate histories of one synthetic funding set. The payment routes
//! and proofs change. The six bitcoin payouts and publication size stay fixed.
//! No bitcoin inputs are signed. This tests accounting, not indistinguishability.
use super::{Quote, Row, bind, distribution};
use crate::plan::Terms;
const PARTICIPANTS: usize = 4;
const EXITS: usize = 6;
const PRINCIPAL: u64 = 4_500_000;
const EXIT: u64 = 3_000_000;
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
    let terms = Terms::new(PARTICIPANTS, 0, EXITS, 4)?;
    let opening = || -> Result<Ledger> {
        let mut ledger = Ledger::open(rows[0].source.point, deposits[0].clone(), schedule()?)?;
        for body in &deposits[1..] {
            ledger.apply_at(1, &Envelope::Deposit(body.clone()))?;
        }
        Ok(ledger)
    };
    let mut book = opening()?;
    bind(terms, &mut book, rows)?;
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
    apply_batch(&mut book, terms.settled(), &a)?;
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
    apply_batch(&mut book, terms.settled(), &b)?;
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
        batches: vec![a, b],
        claims: exits,
    };
    let parts = transcript.pack(terms)?;
    assert_eq!(parts.bytes().len(), terms.capacity());
    let mut replay = opening()?;
    let payees = Transcript::read(&parts)?.apply(terms, &mut replay, rows)?;
    assert_eq!(replay.balance(), 0);
    assert_eq!(replay.spent_count(), 20);
    let size = PRINCIPAL + Quote::new(terms)?.share;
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
    let size = Quote::new(Terms::new(PARTICIPANTS, 0, EXITS, 4)?)?.source(PRINCIPAL)?;
    let rows = (0..PARTICIPANTS as u8)
        .map(|i| {
            let key = |n| [16 * (i + 1) + n; 32];
            Row {
                source: Coin {
                    point: OutPoint::new(Txid::from_byte_array(key(0)), 0),
                    output: pay(key(0), size),
                },
                reserve: key(1),
                transit: vec![key(2), key(3), key(4)],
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

#[test]
fn independent_orders_can_combine_unequal_receipts_and_exit() -> Result<()> {
    use crate::{
        Plan,
        chain::Opening,
        clearing::payments,
        joint::unpack,
        payments::{Directory, Instructions, Invoice, Payments},
    };
    use glyphteck_delivery::recovery::Backup;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rounds/combine");
    let plan = Plan::read(&dir)?;
    let terms = plan.terms()?;
    assert_eq!((terms.funders, terms.exits, terms.refunds), (2, 3, 1));
    let wallets = [Wallet::new(), Wallet::new(), Wallet::new()];
    let directory = Directory {
        invoices: wallets
            .iter()
            .zip(&plan.wallets)
            .map(|(wallet, spec)| Invoice::from_wallet(wallet, spec.deposit_sats))
            .collect(),
        plan,
    };
    let quote = Quote::new(terms)?;
    let mut rows = Vec::new();
    let mut deposits = Vec::new();
    for (i, wallet) in wallets.iter().take(terms.funders).enumerate() {
        let value = directory.invoices[i].deposit_sats;
        deposits.push(wallet.deposit(value)?);
        let key = |n| [(i as u8 + 1) * 16 + n; 32];
        rows.push(Row {
            source: Coin {
                point: OutPoint::new(Txid::from_byte_array(key(0)), 0),
                output: pay(key(0), quote.source(value)?),
            },
            reserve: key(1),
            transit: vec![key(2), key(3), key(4)],
            service: key(5),
        });
    }
    let opening = || -> Result<Opening> {
        let mut ledger = Ledger::open(rows[0].source.point, deposits[0].clone(), schedule()?)?;
        ledger.apply_at(1, &Envelope::Deposit(deposits[1].clone()))?;
        Ok(Opening {
            ledger,
            coins: rows.iter().map(|r| r.source.clone()).collect(),
        })
    };
    let mut book = opening()?.ledger;
    bind(terms, &mut book, &rows)?;
    let mut accounts = vec![];
    for (i, wallet) in wallets.iter().enumerate() {
        let instructions = Instructions::load(
            directory.clone(),
            &dir,
            wallet,
            directory.invoices[i].deposit_sats,
        )?;
        let seed = Backup::new(&wallet.sk())?;
        instructions.remember(&seed)?;
        let user = Payments::begin(
            opening()?,
            rows.clone(),
            instructions,
            wallet,
            (i < terms.funders).then_some(i),
        )?;
        accounts.push((wallet, user, seed));
    }
    let mut batches = Vec::new();
    for step in 0..directory.plan.batches.len() {
        let mut packets = vec![];
        for (wallet, user, seed) in &mut accounts {
            if let Some(bytes) = user.prove(wallet, seed)? {
                packets.push(unpack::<Vec<u8>>(bytes)?);
            }
        }
        assert_eq!(packets.len(), 1);
        let proof = Envelope::decode(&packets[0])?;
        assert_eq!(payments(&proof)?[0].second_nullifier.is_some(), step == 2);
        for (_, user, _) in &mut accounts {
            user.apply(proof.clone())?;
        }
        apply_batch(&mut book, terms.settled(), &proof)?;
        batches.push(proof);
    }
    let mut claims = vec![];
    let amounts = [1_089_999, 550_004, 130_007];
    for (i, wallet) in wallets.iter().enumerate() {
        let inbox = wallet.scan(&book)?;
        assert_eq!(inbox.balance()?, amounts[i]);
        let payout = Payout {
            sats: amounts[i],
            recipient: [i as u8 + 1; 32],
        };
        claims.push(wallet.close(&book, payout)?);
    }
    let transcript = Transcript { batches, claims };
    let parts = transcript.pack(terms)?;
    let mut verified = opening()?.ledger;
    let transcript = Transcript::read(&parts)?;
    assert_eq!(transcript.transfers()?, 3);
    let payees = transcript.apply(terms, &mut verified, &rows)?;
    assert_eq!(verified.balance(), 0);
    assert_eq!(verified.spent_count(), 8);
    for (wallet, claim) in wallets.iter().zip(&transcript.claims) {
        let Envelope::SingleSpend { spend, .. } = claim else {
            unreachable!()
        };
        let notes = wallet.redeemed(&verified, spend)?;
        assert_eq!(notes.balance()?, spend.payout.unwrap().sats);
        assert!(wallet.scan(&verified)?.notes.is_empty());
    }
    let coins = rows
        .iter()
        .map(|r| {
            Ok(Coin {
                point: OutPoint::new(Txid::from_byte_array(r.reserve), 0),
                output: pay(r.reserve, quote.reserve(&r.source)?),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let outputs = distribution(&parts, &coins, &payees)?;
    assert!(
        outputs
            .iter()
            .take(terms.exits)
            .map(|o| o.value.to_sat())
            .eq(amounts)
    );
    let mut changed = payees;
    changed[0].sats += 1;
    assert!(distribution(&parts, &coins, &changed).is_err());
    let mut bytes = parts.bytes().to_vec();
    *bytes.last_mut().unwrap() = 1;
    assert!(Transcript::read(&super::Partitions::new(terms, bytes)?).is_err());
    Ok(())
}

#[test]
fn public_dimensions_come_from_the_transactions() -> Result<()> {
    use crate::{StockRound, chain::Chain};
    let round = StockRound::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/regtest.json"
    ))?;
    let raw = Chain::decode(&round.blocks)?;
    let terms = Terms::from_blocks(&raw)?;
    assert_eq!(terms, Terms::new(4, 1, 6, 4)?);
    assert_eq!(terms.tip() as usize, raw.len());
    assert_eq!(terms.settled(), 128);
    assert!(Terms::from_blocks(&raw[..terms.published() as usize]).is_err());
    assert!(Terms::new(0, 0, 1, 1).is_err());
    assert!(Terms::new(2, 0, 1, 1).is_err());
    assert!(Terms::new(1, 0, 1, 0).is_err());
    assert!(Terms::new(usize::MAX, 1, usize::MAX, 1).is_err());
    assert!(Terms::new(2, 0, 2, usize::MAX).is_err());
    assert!(Terms::new(1, 0, 1, 256).is_err());
    Ok(())
}
