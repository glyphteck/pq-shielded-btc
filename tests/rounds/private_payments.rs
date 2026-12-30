//! Two alternate histories of one synthetic funding set. The payment routes
//! and proofs change. The six bitcoin payouts and publication size stay fixed.
//! No bitcoin inputs are signed. This tests accounting, not indistinguishability.
use super::{Quote, Row, bind, distribution};
use crate::{
    Plan,
    chain::Opening,
    payments::{Directory, Instructions, Payments},
    plan::Terms,
};
use glyphteck_delivery::recovery::Backup;
const PARTICIPANTS: usize = 4;
const EXITS: usize = 6;
const PRINCIPAL: u64 = 4_500_000;
const EXIT: u64 = 3_000_000;
use crate::{
    chain::schedule,
    clearing::{PaymentWindow, Transcript},
    joint::{aggregate, group_claims},
    ledger::{DepositBody, Envelope, Ledger, Payout},
    memo::NoteSize,
    pqsb::pay,
    wallet::Wallet,
};
use anyhow::Result;
use bitcoin::{OutPoint, TxOut, Txid, hashes::Hash};
use glyphteck_regtest::Coin;

fn grouped(claims: Vec<crate::joint::Leaf>) -> Result<Vec<Envelope>> {
    group_claims(claims)?
        .into_iter()
        .map(|leaves| aggregate(crate::agg::Root::Balanced, leaves))
        .collect()
}

fn scenario(
    wallets: &[Wallet; EXITS],
    deposits: &[DepositBody],
    rows: &[Row],
    peers: [usize; PARTICIPANTS],
    destinations: [usize; PARTICIPANTS],
    first: [u64; PARTICIPANTS],
) -> Result<Vec<TxOut>> {
    let terms = Terms::new(PARTICIPANTS, 0, EXITS, crate::witness::Layout::p2wsh(112))?;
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
            &[(wallets[peers[i]].delivery(None), first[i])],
            0,
        )?);
    }
    assert!(
        leaves
            .iter()
            .flat_map(|(s, _)| &s.notes)
            .all(|n| n.memo.wire_len() == NoteSize::Payment.bytes())
    );
    let a = PaymentWindow::new(vec![aggregate(crate::agg::Root::Balanced, leaves)?])?;
    a.apply(&mut book, terms.settled())?;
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
            vec![notes.remove(0)],
            &[(wallets[to].delivery(None), second)],
            0,
        )?);
        expected[i].extend([change, remainder]);
        expected[to].push(second);
    }
    let b = PaymentWindow::new(vec![aggregate(crate::agg::Root::Balanced, leaves)?])?;
    b.apply(&mut book, terms.settled())?;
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
        windows: vec![a, b],
        claims: grouped(exits)?,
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
#[ignore = "proves two complete payment histories with six exits each"]
fn different_private_payments_same_six_public_withdrawals() -> Result<()> {
    let wallets = std::array::from_fn::<_, EXITS, _>(|_| Wallet::new());
    let deposits = wallets[..PARTICIPANTS]
        .iter()
        .map(|w| w.deposit(PRINCIPAL))
        .collect::<Result<Vec<_>>>()?;
    let size = Quote::new(Terms::new(
        PARTICIPANTS,
        0,
        EXITS,
        crate::witness::Layout::p2wsh(112),
    )?)?
    .source(PRINCIPAL)?;
    let rows = (0..PARTICIPANTS as u8)
        .map(|i| {
            let key = |n| [16 * (i + 1) + n; 32];
            Row {
                source: Coin {
                    point: OutPoint::new(Txid::from_byte_array(key(0)), 0),
                    output: pay(key(0), size),
                },
                reserve: key(1),
                service: Some(key(5)),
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

struct Combined {
    directory: Directory,
    path: std::path::PathBuf,
    rows: Vec<Row>,
    deposits: Vec<DepositBody>,
}

impl Combined {
    fn opening(&self) -> Result<Opening> {
        let mut ledger = Ledger::open(
            self.rows[0].source.point,
            self.deposits[0].clone(),
            schedule()?,
        )?;
        ledger.apply_at(1, &Envelope::Deposit(self.deposits[1].clone()))?;
        Ok(Opening {
            ledger,
            coins: self.rows.iter().map(|r| r.source.clone()).collect(),
        })
    }

    fn instructions(&self, i: usize, wallet: &Wallet) -> Result<Instructions> {
        Instructions::load(
            self.directory.clone(),
            &self.path,
            wallet,
            self.directory.invoices[i].deposit_sats,
        )
    }

    fn begin(
        &self,
        i: usize,
        wallet: &Wallet,
        seed: &Backup,
        instructions: Instructions,
    ) -> Result<Payments> {
        instructions.remember(seed)?;
        Payments::begin(
            self.opening()?,
            bitcoin::Network::Regtest,
            self.rows.clone(),
            instructions,
            wallet,
            (i < self.rows.len()).then_some(i),
            seed,
        )
    }
}

type Account = (Wallet, Payments, Backup);

fn combine_accounts() -> Result<(Combined, Vec<Account>)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rounds/combine");
    let plan = Plan::read(&dir)?;
    let terms = plan.terms()?;
    assert_eq!((terms.funders, terms.exits, terms.refunds), (2, 3, 1));
    let seeds = (0..plan.wallets.len())
        .map(|_| Backup::new(Wallet::new().backup().as_slice()))
        .collect::<Result<Vec<_>>>()?;
    let wallets = seeds
        .iter()
        .map(Wallet::from_backup)
        .collect::<Result<Vec<_>>>()?;
    let directory = Directory {
        invoices: wallets
            .iter()
            .zip(&plan.wallets)
            .map(|(wallet, spec)| wallet.payment_invoice(spec.deposit_sats))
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
            service: Some(key(5)),
        });
    }
    let session = Combined {
        directory,
        path: dir,
        rows,
        deposits,
    };
    let mut accounts = vec![];
    for (i, (wallet, seed)) in wallets.into_iter().zip(seeds).enumerate() {
        let user = session.begin(i, &wallet, &seed, session.instructions(i, &wallet)?)?;
        accounts.push((wallet, user, seed));
    }
    Ok((session, accounts))
}

#[test]
fn readiness_needs_no_proof_and_cannot_authorize_an_expired_window() -> Result<()> {
    let (_, mut accounts) = combine_accounts()?;
    for (wallet, user, seed) in &mut accounts {
        assert!(user.plan_close(wallet).is_err());
        assert!(user.prove(wallet, seed, 0).is_err());
        assert!(user.plan_payment(wallet, seed, u32::MAX).is_err());
        user.plan_payment(wallet, seed, 0)?;
        assert!(user.plan_payment(wallet, seed, 0).is_err());
        assert!(user.prove(wallet, seed, u32::MAX).is_err());
    }
    Ok(())
}

#[test]
#[ignore = "proves a multi-window payment and withdrawal history"]
fn independent_orders_can_combine_unequal_receipts_and_exit() -> Result<()> {
    use crate::joint::{WALLET_PACKET, real_submissions};
    use glyphteck_delivery::local::unpack;
    let (session, mut accounts) = combine_accounts()?;
    let terms = session.directory.plan.terms()?;
    let quote = Quote::new(terms)?;
    let mut book = session.opening()?.ledger;
    bind(terms, &mut book, &session.rows)?;
    let mut windows = Vec::new();
    for (step, &width) in session.directory.plan.windows.iter().enumerate() {
        let mut packets = vec![];
        for (wallet, user, seed) in &mut accounts {
            assert!(user.prove(wallet, seed, 0).is_err());
            assert!(user.plan_payment(wallet, seed, u32::MAX).is_err());
            user.plan_payment(wallet, seed, 0)?;
            assert!(user.plan_payment(wallet, seed, 0).is_err());
        }
        for (wallet, user, seed) in &mut accounts {
            assert!(user.prove(wallet, seed, u32::MAX).is_err());
            let bytes = user.prove(wallet, seed, 0)?;
            assert_eq!(bytes.len(), WALLET_PACKET);
            packets.push(unpack::<Option<Vec<u8>>>(bytes)?);
        }
        assert_eq!(packets.len(), session.directory.plan.wallets.len());
        let packets = real_submissions(packets, width)?;
        assert_eq!(packets.len(), 1);
        let proof = Envelope::decode(&packets[0])?;
        assert_eq!(proof.spends()[0].second_nullifier.is_some(), step == 2);
        let window = PaymentWindow::new(vec![proof])?;
        for (_, user, seed) in &mut accounts {
            assert!(user.apply(&window, seed, u32::MAX).is_err());
            user.apply(&window, seed, 0)?;
        }
        window.apply(&mut book, terms.settled())?;
        windows.push(window);
    }
    // A new wallet process can finish after the age limit using exactly
    // the prior decisions. No new proof is permitted for an accepted window.
    for (i, (wallet, _, seed)) in accounts.iter().enumerate() {
        let mut restored = session.begin(i, wallet, seed, session.instructions(i, wallet)?)?;
        for window in &windows {
            restored.plan_payment(wallet, seed, u32::MAX)?;
            restored.prove(wallet, seed, u32::MAX)?;
            restored.apply(window, seed, u32::MAX)?;
        }
    }
    // Re-evaluate the same public payments from the receiver's initial
    // state with a lower cap. Its first receipt fits. Its next one doesn't.
    let recipient = terms.funders;
    let wallet = &accounts[recipient].0;
    let isolated = Backup::new(&accounts[recipient].2.reopen()?.recover()?)?;
    let restricted = || {
        let mut local = session.instructions(recipient, wallet)?;
        local.limits.max_pending_sats -= 1;
        session.begin(recipient, wallet, &isolated, local)
    };
    let mut receiver = restricted()?;
    receiver.plan_payment(wallet, &isolated, 0)?;
    receiver.prove(wallet, &isolated, 0)?;
    receiver.apply(&windows[0], &isolated, 0)?;
    receiver.plan_payment(wallet, &isolated, 0)?;
    receiver.prove(wallet, &isolated, 0)?;
    let error = receiver.apply(&windows[1], &isolated, 0).unwrap_err();
    assert_eq!(error.to_string(), "outside pending payment limits");
    drop(receiver);
    let mut reopened = restricted()?;
    reopened.plan_payment(wallet, &isolated, u32::MAX)?;
    reopened.prove(wallet, &isolated, u32::MAX)?;
    reopened.apply(&windows[0], &isolated, u32::MAX)?;
    assert!(reopened.plan_payment(wallet, &isolated, u32::MAX).is_err());
    let mut claims = vec![];
    let amounts = [1_089_999, 550_004, 130_007];
    for (i, (wallet, _, _)) in accounts.iter().enumerate() {
        let inbox = wallet.scan(&book)?;
        assert_eq!(inbox.balance()?, amounts[i]);
        let payout = Payout {
            sats: amounts[i],
            recipient: [i as u8 + 1; 32],
        };
        claims.push(wallet.close(&book, payout)?);
    }
    let transcript = Transcript {
        windows,
        claims: grouped(claims)?,
    };
    let parts = transcript.pack(terms)?;
    let mut verified = session.opening()?.ledger;
    let transcript = Transcript::read(&parts)?;
    assert_eq!(transcript.transfers(), 3);
    let payees = transcript.apply(terms, &mut verified, &session.rows)?;
    assert_eq!(verified.balance(), 0);
    assert_eq!(verified.spent_count(), 8);
    let mut withdrawals = transcript.withdrawals()?;
    withdrawals.sort_unstable_by_key(|s| s.payout.unwrap().recipient);
    for ((wallet, _, _), spend) in accounts.iter().zip(withdrawals) {
        let notes = wallet.redeemed(&verified, std::slice::from_ref(spend))?;
        assert_eq!(notes.balance()?, spend.payout.unwrap().sats);
        assert!(wallet.scan(&verified)?.notes.is_empty());
    }
    let coins = session
        .rows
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
    assert!(Transcript::read(&super::WitnessPlan::new(terms, bytes)?).is_err());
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
    assert_eq!(
        terms,
        Terms::new(3, 1, 4, crate::witness::Layout::p2wsh(56))?
    );
    assert_eq!(terms.max_height() as usize, raw.len());
    assert_eq!(terms.settled(), 119);
    assert!(Terms::from_blocks(&raw[..terms.published() as usize]).is_err());
    assert!(Terms::new(0, 0, 1, crate::witness::Layout::p2wsh(1)).is_err());
    assert!(Terms::new(2, 0, 1, crate::witness::Layout::p2wsh(1)).is_err());
    assert!(Terms::new(1, 0, 1, crate::witness::Layout::p2wsh(0)).is_err());
    assert!(Terms::new(usize::MAX, 1, usize::MAX, crate::witness::Layout::p2wsh(1)).is_err());
    assert!(Terms::new(2, 0, 2, crate::witness::Layout::p2wsh(usize::MAX)).is_err());
    assert!(Terms::new(1, 0, 1, crate::witness::Layout::p2wsh(256 * 28 + 1)).is_err());
    Ok(())
}
