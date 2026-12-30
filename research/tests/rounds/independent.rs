//! Directly exercise the wallet request, atomic update, undo and pruned
//! paths without starting a prover. Unproved requests stay inside tests.
use super::*;
use glyphteck_delivery::recovery::Backup;
use glyphteck_payments::Delivery;

fn wallet(n: u8) -> Result<Wallet> {
    Wallet::recover(&Backup::new(&[n; 32])?)
}

// Build the same private request as the proving path. An unsigned template
// must never be accepted through the public verification path.
fn local(book: &Book, draft: Draft) -> Result<Authorized> {
    let Draft {
        position,
        anchor,
        action: (event, secrets),
    } = draft;
    let (template, _) = anchor.transaction(&event, None)?;
    let request = crate::program::request(
        anchor.image,
        &template,
        std::slice::from_ref(&anchor.coin.output),
        &borsh::to_vec(&event)?,
        anchor.state,
        secrets,
    )?;
    assert!(request.check().is_some());
    assert!(
        book.verify(&Certificate {
            position,
            tx: template
        })
        .is_err()
    );
    Ok(Authorized {
        position,
        anchor: anchor.coin.point.txid.to_byte_array(),
        authorization: request.ctx,
        event,
    })
}

fn certified(request: &mut rolling::Request) -> &mut rolling::Authorization {
    let rolling::Evidence::Certified(auth) = &mut request.evidence else {
        panic!("expected a certified spend")
    };
    auth
}

fn transfer(
    book: &Book,
    history: &[Delivery],
    from: &Wallet,
    to: &Wallet,
    sats: u64,
) -> Result<Authorized> {
    let pool = book.tip().pool()?;
    let view = WalletWitness::restore(from, pool, history)?;
    let payment = view.spend(from, vec![(to.address(), sats)], None, PROOF_FEE)?;
    local(book, book.draft(&view, payment)?)
}

fn extend(history: &mut Vec<Delivery>, block: &Applied) {
    for step in &block.changes {
        let Event::Spend { notes, .. } = &step.event else {
            panic!("unexpected credit")
        };
        history.extend(notes.iter().cloned());
    }
}

#[test]
#[ignore = "requires glyphteck-proof-regtestd on PATH, no prover"]
fn local_recovery_matches_the_verified_stream_across_closure_and_rollback() -> Result<()> {
    use glyphteck_regtest::{Engine, RegtestNode as Node, round};
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/independent-forward.json");
    let recording: recording::Recording = round::read(&path)?;
    let node = Node::import(Engine::Proof, &recording.blocks)?;
    let tip = node.tip()?;
    // The last two withdrawals in this recording each have a personal
    // collection in the next block. Only the last one closes the pool.
    let close = tip.0 - 1;
    let backing = Coin::at(&funding::at(&node, close - 2)?, 0)?;
    let payout = Coin::at(&funding::at(&node, close)?, 0)?;
    let saved = Backup::new(&[57; 32])?;
    let mut scan = WalletScan::new(&saved)?;
    let mut prefix = None;
    let end = visit(&node, tip, |record| {
        if let Record::Transition { extra, tx, paths } = record
            && tx.compute_txid() == payout.point.txid
        {
            let cache = scan.checkpoint(&saved, &backing)?;
            prefix = Some(WalletScan::resume(&saved, &backing, &cache)?.finish(&backing)?);
            // The same txid with the proof omitted must still fail on the
            // public input path, even after the local verifier saw the proof.
            let mut missing = tx.clone();
            let w = &tx.input[0].witness;
            missing.input[0].witness = bitcoin::Witness::from_slice(&[&w[0], &w[1], &w[2], &[]]);
            assert_eq!(missing.compute_txid(), tx.compute_txid());
            let mut reader = WalletScan::resume(&saved, &backing, &cache)?;
            assert!(
                reader
                    .push(Record::Transition {
                        tx: &missing,
                        extra,
                        paths,
                    })
                    .is_err()
            );
            assert!(reader.finish(&backing).is_err());
        }
        scan.push(record)
    })?;
    assert_eq!(end, payout);
    for closed in [scan.finish(&payout)?, wallet_at(&node, tip, &saved)?] {
        assert!(closed.witness.is_none() && closed.withdrawals.is_empty());
        assert_eq!((closed.notes(), closed.sats()?), (0, 0));
    }
    let prior = prefix.context("missing closing update")?;
    let witness = prior.witness.context("expected open pool")?;
    node.check_rollback(close, |short| {
        assert!(wallet_at(short, tip, &saved).is_err());
        let (live, local) = stream::for_spend(short, &saved)?;
        assert_eq!(live.backing()?, &backing);
        assert_eq!(local.root(), witness.root());
        assert_eq!(local.sats()?, witness.sats()?);
        assert_eq!(local.notes(), witness.notes());
        Ok(())
    })?;
    node.stop()
}

#[test]
#[ignore = "requires glyphteck-proof-regtestd on PATH, no prover"]
fn independent_funding_binds_the_live_coin_and_historical_receipts() -> Result<()> {
    use glyphteck_delivery::recovery::Store;
    let path = std::env::temp_dir().join(format!("independent-{}", rand::random::<u64>()));
    let image = Images::pinned()?.rolling;
    Store::run("funding-test", &path, |store| {
        use bitcoin::{Address, Network};
        use glyphteck_regtest::{Engine, RegtestNode as Node, read_data};
        use rolling::Approval;
        let saved = Wallet::create(store)?;
        let a = Wallet::recover(&saved)?;
        let b = wallet(2)?;
        let c = wallet(3)?;
        let addresses = [&a, &b]
            .map(|w| -> Result<Address> {
                let script = ScriptBuf::from_bytes(glyphteck_payments::p2mr(
                    w.payout(funding::entry_key())?.root(),
                ));
                Ok(Address::from_script(&script, Network::Regtest)?)
            })
            .into_iter()
            .collect::<Result<Vec<_>>>()?;
        let node = Node::matured(Engine::Proof, store, &addresses)?;
        let source = Coin::at(&node.block(1)?.txdata[0], 0)?;
        let incoming = Coin::at(&node.block(2)?.txdata[0], 0)?;
        let blocks = node.blocks(node.height()?)?;
        assert!(funding::join(&saved, &a, blocks.clone(), incoming.clone(), 3_000_000).is_err());
        let tx = funding::join(&saved, &a, blocks, source, 3_000_000)?;
        crate::chain::mine(&node, &tx, node.height()? + 1, crate::chain::owner_fee(&tx))?;
        let (mut live, view) = stream::for_spend(&node, &saved)?;
        assert_eq!(view.sats()?, 3_000_000);
        // The live owner can withdraw every sat after fees with one
        // request. An unproved request never authorizes a coin on its own.
        let amount = view.sats()? - PROOF_FEE;
        let withdraw = || view.spend(&a, vec![], Some(amount), PROOF_FEE);
        let stale = live.book.draft(&view, withdraw()?)?;
        let (bare, direct) = live.owner_request(live.book.draft(&view, withdraw()?)?)?;
        assert!(matches!(direct.check(), Some(Approval::Direct)));
        assert_eq!(bare.output.len(), 1);
        assert_eq!(bare.output[0].value.to_sat(), amount);
        assert!(live.confirm(&bare, None).is_err());
        let mut decoded: rolling::Request = borsh::from_slice(&borsh::to_vec(&direct)?)?;
        assert!(matches!(decoded.check(), Some(Approval::Direct)));
        decoded.spend.inputs[0].previous.sats += 1;
        assert!(decoded.check().is_none());
        decoded.spend.inputs[0].previous.sats -= 1;
        decoded.spend.outputs[0].sats -= 1;
        assert!(decoded.check().is_none());
        decoded.spend.outputs[0].sats += 1;
        assert!(decoded.check().is_some());
        let rolling::Evidence::Direct(Secrets::Spend { secret, .. }) = &mut decoded.evidence else {
            panic!("expected a private owner opening")
        };
        secret[0] ^= 1;
        assert!(decoded.check().is_none());
        decoded.evidence = rolling::Evidence::Direct(Secrets::Deposit);
        assert!(decoded.check().is_none());
        let tip = node.tip()?;
        let fresh = wallet_at(&node, tip, &saved)?;
        assert_eq!(fresh.sats()?, 3_000_000);
        assert!(fresh.withdrawals.is_empty());
        assert!(wallet_at(&node, (tip.0 - 1, tip.1), &saved).is_err());
        let first: funding::Opening = borsh::from_slice(read_data(&tx)?)?;
        let mut scan = WalletScan::new(&saved)?;
        let active = visit(&node, tip, |item| scan.push(item))?;
        assert_eq!(live.backing()?, &active);
        let mut changed = active.clone();
        changed.point.vout += 1;
        let wrong_wallet = Backup::new(&[4; 32])?;
        assert!(scan.checkpoint(&wrong_wallet, &active).is_err());
        assert!(scan.checkpoint(&saved, &changed).is_err());
        let cache = scan.checkpoint(&saved, &active)?;
        assert!(scan.finish(&changed).is_err());
        assert!(WalletScan::resume(&saved, &changed, &cache).is_err());
        assert!(WalletScan::resume(&wrong_wallet, &active, &cache).is_err());
        let mut corrupt = cache.clone();
        corrupt[0] ^= 1;
        assert!(WalletScan::resume(&saved, &active, &corrupt).is_err());
        let reopened = WalletScan::resume(&saved, &active, &cache)?;
        assert!(reopened.finish(&changed).is_err());
        let reopened = WalletScan::resume(&saved, &active, &cache)?.finish(&active)?;
        assert_eq!(reopened.sats()?, fresh.sats()?);
        assert_eq!(reopened.notes(), 1);
        let view = reopened.witness.context("missing cached note")?;
        let pay = view.spend(&a, vec![(b.address(), 1_000_000)], None, PROOF_FEE)?;
        let draft = live.book.draft(&view, pay)?;
        live.owner_request(draft)?;
        let owner = node.spent_inputs(&tx, tip.1)?;
        let opening = Record::Opening {
            source: &owner[0],
            tx: &tx,
        };
        let mut scan = WalletScan::new(&saved)?;
        scan.push(opening)?;
        assert!(scan.push(opening).is_err());
        assert!(scan.finish(&active).is_err());
        node.mine_empty(3)?;
        let later = wallet_at(&node, node.tip()?, &saved)?;
        assert_eq!(
            later.witness.as_ref().unwrap().root(),
            fresh.witness.as_ref().unwrap().root()
        );
        assert_eq!(later.sats()?, fresh.sats()?);
        ensure!(node.unspent(live.backing()?)?);
        let credit = b.deposit(2_800_000)?;
        let history = vec![first.credit.delivery(), credit.delivery()];
        let (deposit, mut req) = live.deposit_request(&incoming, credit)?;
        assert!(matches!(req.check(), Some(Approval::Direct)));
        assert!(live.confirm(&deposit, Some(&incoming)).is_err());
        req.spend.inputs[0].previous.sats += 1;
        assert!(req.check().is_none());
        req.spend.inputs[0].previous.sats -= 1;
        req.spend.outputs[1].sats -= 1;
        assert!(req.check().is_none());
        req.spend.outputs[1].sats += 1;
        assert!(req.check().is_some());
        live.book.apply(vec![(
            borsh::from_slice(&req.spend.data)?,
            Some(incoming.sats()),
        )])?;
        let mut live = settlement::Live::open(live.book, &deposit, image)?;
        assert!(live.owner_request(stale).is_err());
        let one = transfer(&live.book, &history, &a, &c, 900_000)?;
        let two = transfer(&live.book, &history, &b, &c, 1_000_000)?;
        assert_eq!(one.anchor, two.anchor);
        let (template, request) = live.request(one)?;
        // These are pure guest preflights. A bare request is neither a
        // receipt nor a confirmed change to the live coin.
        assert!(live.confirm(&template, None).is_err());
        assert!(request.check().is_some());
        live.book
            .apply(vec![(borsh::from_slice(&request.spend.data)?, None)])?;
        let live = settlement::Live::open(live.book, &template, image)?;
        assert_ne!(live.book.tip().id, two.anchor);
        let (_, mut request) = live.request(two)?;
        let Some(Approval::Compose(leaf, journal)) = request.check() else {
            anyhow::bail!("historical payment")
        };
        assert_eq!(leaf, Images::pinned()?.pool);
        assert_eq!(journal, certified(&mut request).spend.journal());
        let auth = std::mem::replace(
            &mut request.evidence,
            rolling::Evidence::Direct(Secrets::Deposit),
        );
        assert!(request.check().is_none());
        request.evidence = auth;
        request.spend.outputs[0].sats += 1;
        assert!(request.check().is_none());
        request.spend.outputs[0].sats -= 1;
        request.spend.lock_time = 1;
        assert!(request.check().is_none());
        request.spend.lock_time = 0;
        request.spend.inputs[0].sequence -= 1;
        assert!(request.check().is_none());
        request.spend.inputs[0].sequence += 1;
        certified(&mut request).spend.data[1] ^= 1;
        assert!(request.check().is_none());
        certified(&mut request).spend.data[1] ^= 1;
        certified(&mut request).spend.inputs[0].txid[0] ^= 1;
        assert!(request.check().is_none());
        certified(&mut request).spend.inputs[0].txid[0] ^= 1;
        certified(&mut request).spend.outputs[0].sats -= 1;
        assert!(request.check().is_none());
        certified(&mut request).spend.outputs[0].sats += 1;
        assert!(request.check().is_some());
        let encoded = borsh::to_vec(&request)?;
        let mut pure: rolling::Request = borsh::from_slice(&encoded)?;
        assert!(pure.check().is_some());
        let path = &mut certified(&mut pure).path;
        let original = path.position;
        path.position += 1;
        assert!(pure.check().is_none());
        let path = &mut certified(&mut pure).path;
        path.position = original;
        path.siblings[0][0] ^= 1;
        assert!(pure.check().is_none());
        certified(&mut pure).path.siblings.clear();
        assert!(pure.check().is_none());
        node.stop()
    })
}

#[test]
fn independent_receipts_follow_live_markers_and_undo() -> Result<()> {
    let a = wallet(1)?;
    let b = wallet(2)?;
    let c = wallet(3)?;
    let initial = a.deposit(3_000_000)?;
    let incoming = b.deposit(3_000_000)?;
    let mut history = vec![initial.delivery(), incoming.delivery()];
    let (pool, _) = Pool::open([9; 32], 0, initial.value, &initial).context("opening")?;
    let mut book = Book::new(pool, initial.value)?;
    book.apply(vec![(
        Event::Deposit(incoming),
        Some(3_000_000 + state_fee(true)),
    )])?;
    let first = book.tip().id;
    let receiver = WalletWitness::restore(&c, book.tip().pool()?, &history)?;
    let sender = WalletWitness::restore(&a, book.tip().pool()?, &history)?;
    assert_eq!(receiver.notes(), 0);
    assert!(sender.inputs(&b).is_err());
    let pay_a = |ledger: &Book| transfer(ledger, &history, &a, &c, 900_000);
    let pay_b = |ledger: &Book| transfer(ledger, &history, &b, &c, 1_100_000);
    // A preview must check the exact local order without accepting a
    // different amount, exposing a balance or clearing the last undo.
    let rollback = book.undo.as_ref().unwrap().id;
    let (predicted, proposal) = book.transition(vec![(pay_a(&book)?.event, None)])?;
    let check = |amount| receipt::check_credit(first, &predicted, &proposal, &c, &receiver, amount);
    check(900_000)?;
    assert!(check(899_999).is_err());
    assert!(check(900_001).is_err());
    assert!(check(0).is_err());
    assert_eq!(book.undo.as_ref().unwrap().id, rollback);
    assert_eq!(book.tip().id, first);
    assert_eq!(receiver.sats()?, 0);
    // Two different payments of the same note must both roll back.
    assert!(book.commit(vec![pay_a(&book)?, pay_a(&book)?]).is_err());
    assert_eq!((book.tip().id, book.tip().balance), (first, 6_000_000));
    let both = book.commit(vec![pay_a(&book)?, pay_b(&book)?])?;
    let joined = both.follow(first, &c, &receiver)?.unwrap();
    assert_eq!((joined.notes(), joined.sats()?), (2, 2_000_000));
    assert!(both.follow(first, &b, &receiver).is_err());
    assert!(both.follow(both.after, &c, &receiver).is_err());
    assert!(book.disconnect(first).is_err());
    book.disconnect(both.after)?;
    assert_eq!(book.tip().id, first);
    assert!(book.anchor(3, both.after).is_err());
    assert!(book.disconnect(first).is_err());
    let a1 = pay_a(&book)?;
    let a2 = pay_a(&book)?;
    let b1 = pay_b(&book)?;
    let conflict = pay_b(&book)?;
    drop((a, b));
    let block = book.commit(vec![a1])?;
    assert_eq!(sender.sats()?, 3_000_000);
    let left = block.follow(first, &wallet(1)?, &sender)?.unwrap();
    assert_eq!((left.notes(), left.sats()?), (1, 2_100_000 - PROOF_FEE));
    assert!(book.commit(vec![a2]).is_err());
    assert_eq!(book.tip().id, block.after);
    let next = block.follow(first, &c, &receiver)?.unwrap();
    assert_eq!(next.sats()?, 900_000);
    extend(&mut history, &block);
    let second = book.commit(vec![b1])?;
    // The historical root is still accepted. Only the spent markers
    // prevent the conflicting payment.
    assert!(book.anchor(1, first).is_ok());
    assert!(book.commit(vec![conflict]).is_err());
    assert!(second.follow(block.after, &c, &receiver).is_err());
    let received = second.follow(block.after, &c, &next)?.unwrap();
    extend(&mut history, &second);
    let full = book.tip().pool()?;
    let restored = WalletWitness::restore(&wallet(3)?, full, &history)?;
    assert_eq!(received.root(), full.root());
    assert_eq!(received.sats()?, 2_000_000);
    assert_eq!(received.notes(), 2);
    assert_eq!(
        borsh::to_vec(&received.inputs(&c)?)?,
        borsh::to_vec(&restored.inputs(&c)?)?
    );
    assert!(received.path_bytes()? < borsh::object_length(full)?);
    println!(
        "{} bytes retained paths, {} bytes full pool, {} bytes encrypted history",
        received.path_bytes()?,
        borsh::object_length(full)?,
        borsh::object_length(&history)?
    );
    let payout = received.sats()? - PROOF_FEE;
    let exit = received.spend(&c, vec![], Some(payout), PROOF_FEE)?;
    let signed = local(&book, book.draft(&received, exit)?)?;
    let previous = book.state()?.root();
    let last = book.commit(vec![signed])?;
    assert!(book.anchor(2, block.after).is_ok());
    assert!(book.anchor(4, last.after).is_ok());
    assert_eq!(book.tip().payouts[0].sats, payout);
    assert_eq!(
        last.follow(second.after, &c, &received)?.unwrap().notes(),
        0
    );
    book.disconnect(last.after)?;
    assert_eq!(book.state()?.root(), previous);
    assert!(book.anchor(2, block.after).is_ok());
    assert!(book.anchor(4, last.after).is_err());
    assert!(book.disconnect(second.after).is_err());
    assert!(book.tip().payouts.is_empty());
    assert_eq!(book.tip().id, second.after);
    assert_eq!(book.tip().pool()?.root(), received.root());
    Ok(())
}

// The outer rolling program locks the bitcoin output. The book's inner
// pool image identifies historical note authorizations.
fn funded_holder(
    sender: &Wallet,
    sats: u64,
    rolling_image: Hash,
) -> Result<(Book, Transaction, Vec<Delivery>)> {
    let opening = funding::Opening {
        credit: sender.deposit(sats)?,
    };
    let source = Coin {
        point: OutPoint::new(Txid::from_byte_array([0x41; 32]), 0),
        output: TxOut {
            value: Amount::from_sat(5_000_000),
            script_pubkey: ScriptBuf::from_bytes(glyphteck_payments::p2mr([7; 32])),
        },
    };
    let (book, tx) = opening.build(&source, rolling_image)?;
    Ok((book, tx, vec![opening.credit.delivery()]))
}

#[test]
fn compact_slots_recover_but_the_current_rolling_guest_rejects_them() -> Result<()> {
    use crate::participant::Invoice;
    use glyphteck_delivery::{MLKEM768_CT_LEN, NoteSize};

    let image = Images::pinned()?.rolling;
    let mut samples = Vec::new();
    for payout in [None, Some(500_000)] {
        let balance = 764_000 + PROOF_FEE + payout.unwrap_or(0);
        let extra = if payout.is_some() { 40 } else { 0 };
        let mut pair = None;
        let mut payee_slots = [false; 2];
        for (sender, receiver, change, amount) in
            [(1, 2, 364_000, 400_000), (2, 1, 400_000, 364_000)]
        {
            let invoice = Invoice::new(&wallet(receiver)?);
            let owner = wallet(sender)?;
            let (book, tx, history) = funded_holder(&owner, balance, image)?;
            let live = settlement::Live::open(book, &tx, image)?;
            let view = WalletWitness::restore(&owner, live.book.tip().pool()?, &history)?;
            let (mut event, mut secrets) = view.spend(
                &owner,
                vec![(invoice.clone().address()?, amount)],
                payout,
                PROOF_FEE,
            )?;
            // Two isolated histories spend from opposite owners. Hold the
            // sorted output pair fixed so the payee occupies each index
            // exactly once, regardless of the wallet's random blindings.
            if let Some((deliveries, openings)) = pair.take() {
                let (Event::Spend { notes, .. }, Secrets::Spend { outputs, .. }) =
                    (&mut event, &mut secrets)
                else {
                    panic!("expected a payment")
                };
                *notes = deliveries;
                *outputs = openings;
            }
            let draft = live.book.draft(&view, (event, secrets))?;
            let (_, mut request) = live.owner_request(draft)?;
            assert!(matches!(request.check(), Some(rolling::Approval::Direct)));
            assert_eq!(request.spend.data.len(), 11_182 + extra);

            let mut candidate: Event = borsh::from_slice(&request.spend.data)?;
            let Event::Spend { notes, .. } = &mut candidate else {
                panic!("expected a spend")
            };
            let rolling::Evidence::Direct(auth) = &request.evidence else {
                panic!("expected owner authorization")
            };
            let Secrets::Spend { outputs, .. } = auth else {
                panic!("expected private openings")
            };
            let original = notes.clone();
            let recipient = invoice.address()?;
            let returning = owner.address();
            let index = outputs
                .iter()
                .position(|n| n.owner == recipient.owner)
                .context("payee")?;
            payee_slots[index] = true;
            for (i, (slot, note)) in notes.iter_mut().zip(outputs).enumerate() {
                let (address, sats) = if i == index {
                    (&recipient, amount)
                } else {
                    (&returning, change)
                };
                assert_eq!((note.owner, note.value), (address.owner, sats));
                assert_eq!(slot.commitment, note.commitment());
                assert_eq!(slot.memo.len(), 5_522);
                slot.memo.clear();
                NoteSize::Payment
                    .seal(&address.kem, &slot.commitment, sats, &note.blind, None)?
                    .encode(&mut slot.memo);
                assert_eq!(slot.memo.len(), 1_168);
                assert!(!slot.valid());
            }
            assert_ne!(
                &notes[0].memo[..MLKEM768_CT_LEN],
                &notes[1].memo[..MLKEM768_CT_LEN]
            );
            // The same openings still balance. The existing insertion rule
            // rejects the new delivery width even before receipt verification.
            assert!(request.paths.authorize(&candidate, auth, balance, PROOF_FEE));
            assert!(
                request
                    .state
                    .advance(&request.paths, None, &candidate)
                    .is_none()
            );
            request.spend.data = borsh::to_vec(&candidate)?;
            assert_eq!(request.spend.data.len(), 2_474 + extra);
            assert!(request.check().is_none());
            let rolling::Evidence::Direct(Secrets::Spend { outputs, .. }) = request.evidence else {
                unreachable!()
            };
            pair = Some((original, outputs));
            samples.push((request.spend.data, index, sender, receiver, change, amount));
        }
        assert_eq!(payee_slots, [true, true]);
    }

    // All sender state and private openings have gone out of scope.
    for (bytes, index, sender, receiver, change, amount) in samples {
        let Event::Spend { notes, .. } = borsh::from_slice(&bytes)? else {
            panic!("expected a spend")
        };
        let recipient = wallet(receiver)?;
        let payer = wallet(sender)?;
        for (i, slot) in notes.iter().enumerate() {
            recipient.assert_payment_slot(slot, (i == index).then_some(amount))?;
            payer.assert_payment_slot(slot, (i != index).then_some(change))?;
        }
    }
    Ok(())
}

#[test]
fn onward_payment_and_exit_use_one_owner_request_after_restart() -> Result<()> {
    use crate::{chain::owner_fee, participant::collection};
    use glyphteck_delivery::local::encode;
    use settlement::OwnerAction;

    let instructions: plan::Plan = serde_json::from_str(include_str!("independent-forward.json"))?;
    let quote = instructions.budget()?;
    let rolling_image = Images::pinned()?.rolling;
    // Compare the same instructions with and without a separate payment.
    // Each visit starts over with just that holder's seed and public history.
    for joined in [false, true] {
        let initial = quote.deposits_sats;
        let (mut book, mut tx, mut history) = funded_holder(&wallet(1)?, initial, rolling_image)?;
        let opening_fee = owner_fee(&tx);
        let pool = book.tip().pool()?.id;
        let invoices = (0..quote.recipients.len())
            .map(|id| Ok(receipt::Request::new(&wallet(u8::try_from(id + 2)?)?, pool)))
            .collect::<Result<Vec<_>>>()?;
        let first = OwnerAction::Pay(vec![
            (invoices[0].note.clone(), 1_400_000),
            (invoices[1].note.clone(), 1_600_000),
        ]);
        let mut visits = vec![(1, first, initial, 0)];
        let instruction = instructions.withdrawals[0].amount;
        assert!(instruction.resolve(&invoices[..2]).is_err());
        let (sats, change, payment) = instruction.resolve(&invoices)?.amounts(1_400_000, 1)?;
        let (payment, available, change) = if joined {
            (payment, 1_400_000, change)
        } else {
            let order = payment.context("missing payment")?;
            let pay = OwnerAction::Pay(vec![(order.recipient, order.sats)]);
            visits.push((2, pay, 1_400_000, 864_000));
            (None, 864_000, change - PROOF_FEE)
        };
        let fixed = OwnerAction::withdrawal(sats, payment);
        let key = encode(&fixed)?;
        assert_eq!(key == encode(&OwnerAction::Withdraw(sats))?, !joined);
        for (id, amount) in [(1, 400_000), (2, 400_001)] {
            let changed = OwnerAction::PayAndWithdraw {
                sats,
                payment: (invoices[id].note.clone(), amount),
            };
            assert_ne!(key, encode(&changed)?);
        }
        visits.push((2, fixed, available, change));
        // The onward payee exits without the payer. The payer later returns
        // to spend the recovered change and closes the pool alone.
        for (id, balance) in [(4, 400_000), (3, 1_600_000), (2, change)] {
            let exit = OwnerAction::Withdraw(balance - PROOF_FEE);
            visits.push((id, exit, balance, 0));
        }
        let updates = visits.len();
        let mut collected = 0;
        let mut events = 0;
        for (id, intent, balance, retained) in visits {
            let owner = wallet(id)?;
            let mut live = settlement::Live::open(book, &tx, rolling_image)?;
            let view = WalletWitness::restore(&owner, live.book.tip().pool()?, &history)?;
            assert_eq!((view.notes(), view.sats()?), (1, balance));
            if matches!(&intent, OwnerAction::PayAndWithdraw { .. }) {
                let self_payment = OwnerAction::PayAndWithdraw {
                    sats,
                    payment: (invoices[0].note.clone(), 400_000),
                };
                assert!(live.prepare_owner(&owner, &view, self_payment).is_err());
                let other = wallet(4)?;
                assert!(
                    live.prepare_owner(&other, &view, OwnerAction::Withdraw(sats))
                        .is_err()
                );
            }
            let (template, request) = live.prepare_owner(&owner, &view, intent)?;
            assert!(matches!(request.check(), Some(rolling::Approval::Direct)));
            assert!(live.confirm(&template, None).is_err());
            let event: Event = borsh::from_slice(&request.spend.data)?;
            let Event::Spend {
                nullifiers, payout, ..
            } = &event
            else {
                panic!("expected a note spend")
            };
            assert!(view.spends_any(nullifiers));
            if let Some(payout) = payout {
                assert_eq!(payout.root, owner.payout(nullifiers[0])?.root());
                if retained > 0 {
                    assert_eq!(payout.sats, 500_000);
                }
            }
            events += request.spend.data.len();
            let before = live.book.tip().id;
            let step = live.book.apply(vec![(event, None)])?;
            let next = step.follow(before, &owner, &view)?;
            assert_eq!(next.as_ref().map_or(Ok(0), WalletWitness::sats)?, retained);
            if !live.book.tip().payouts.is_empty() {
                let coin = live.withdrawal(&template)?;
                let sweep = collection(coin.point, [0; 32], coin.sats())?;
                collected += sweep.output[0].value.to_sat();
            }
            extend(&mut history, &step);
            book = live.book;
            tx = template;
        }
        assert!(book.tip().pool.is_none());
        assert_eq!((book.tip().balance, tx.output.len()), (0, 1));
        assert_eq!(tx.output[0].value.to_sat(), change - PROOF_FEE);
        assert_eq!(updates, if joined { 5 } else { 6 });
        assert_eq!(events, 4 * 11_222 + (updates - 4) * 11_182);
        let fees = initial + opening_fee - collected;
        assert_eq!(fees, if joined { 706_842 } else { 842_842 });
        assert_eq!(fees, quote.miner_sats + if joined { 0 } else { PROOF_FEE });
    }
    Ok(())
}

#[test]
fn equal_partial_exits_preserve_different_private_balances() -> Result<()> {
    // Compare public amounts and frame lengths, not anonymity. These are
    // preflight requests. None contains a proof or a usable bitcoin spend.
    fn profile(left: u64) -> Result<Vec<(Vec<u64>, usize)>> {
        let sender = wallet(1)?;
        let receivers = [wallet(2)?, wallet(3)?];
        let values = [left, 3_000_000 - left];
        let rolling_image = Images::pinned()?.rolling;
        let (mut book, mut tx, mut history) =
            funded_holder(&sender, 3_000_000 + PROOF_FEE, rolling_image)?;
        let mut public = Vec::new();
        for (i, owner) in [&sender, &receivers[0], &receivers[1]]
            .into_iter()
            .enumerate()
        {
            let mut live = settlement::Live::open(book, &tx, rolling_image)?;
            let view = WalletWitness::restore(owner, live.book.tip().pool()?, &history)?;
            let action = if i == 0 {
                view.spend(
                    owner,
                    receivers
                        .iter()
                        .zip(values)
                        .map(|(w, sats)| (w.address(), sats))
                        .collect(),
                    None,
                    PROOF_FEE,
                )?
            } else {
                assert_eq!(view.sats()?, values[i - 1]);
                view.spend(owner, vec![], Some(1_000_000), PROOF_FEE)?
            };
            let (template, request) = live.owner_request(live.book.draft(&view, action)?)?;
            assert!(matches!(request.check(), Some(rolling::Approval::Direct)));
            assert!(live.confirm(&template, None).is_err());
            public.push((
                template
                    .output
                    .iter()
                    .map(|out| out.value.to_sat())
                    .collect(),
                request.spend.data.len(),
            ));
            let step = live
                .book
                .apply(vec![(borsh::from_slice(&request.spend.data)?, None)])?;
            extend(&mut history, &step);
            book = live.book;
            tx = template;
        }
        assert_eq!(book.tip().balance, 728_000);
        for (i, owner) in receivers.iter().enumerate() {
            let remaining = values[i] - 1_000_000 - PROOF_FEE;
            let view = WalletWitness::restore(owner, book.tip().pool()?, &history)?;
            assert_eq!((view.notes(), view.sats()?), (1, remaining));
            let exit = view.spend(owner, vec![], Some(remaining - PROOF_FEE), PROOF_FEE)?;
            book.draft(&view, exit)?;
        }
        Ok(public)
    }
    let first = profile(1_400_000)?;
    assert_eq!(first, profile(1_500_000)?);
    assert_eq!(first[1].0, [1_864_000, 1_000_000]);
    assert_eq!(first[2].0, [728_000, 1_000_000]);
    Ok(())
}

#[test]
fn a_pruned_holder_keeps_spending_across_unrelated_deposits() -> Result<()> {
    // Exercise the same paths and host accounting as the guest, without
    // producing receipts or treating the simulated updates as confirmed.
    let owner = wallet(4)?;
    let other = wallet(5)?;
    let initial = owner.deposit(2_000_000)?;
    let (pool, _) = Pool::open([7; 32], 0, initial.value, &initial).context("opening")?;
    let mut view = WalletWitness::restore(&owner, &pool, &[initial.delivery()])?;
    let mut book = Book::new(pool, initial.value)?;
    // Prepare before every unrelated credit. No new authorization is
    // required to use this note on the much later branch.
    let amount = initial.value - PROOF_FEE;
    let action = view.spend(&owner, vec![], Some(amount), PROOF_FEE)?;
    let earlier = local(&book, book.draft(&view, action)?)?;
    let mut encrypted = borsh::object_length(&initial.delivery())?;
    let start = std::time::Instant::now();
    for _ in 0..64 {
        let before = book.tip().id;
        let d = other.deposit(1_000_000)?;
        let source = d.value + state_fee(true);
        encrypted += borsh::object_length(&d.delivery())?;
        let applied = book.apply(vec![(Event::Deposit(d), Some(source))])?;
        view = applied
            .follow(before, &owner, &view)?
            .context("wallet closed")?;
        assert_eq!((view.notes(), view.sats()?), (1, initial.value));
        assert_eq!(view.root(), book.tip().pool()?.root());
    }
    let elapsed = start.elapsed();
    let full = borsh::object_length(book.tip().pool()?)?;
    let frontier_bytes = borsh::object_length(&book.state()?.history)?;
    assert_eq!(frontier_bytes, 12 + 2 * 32);
    let inclusion = book.anchor(earlier.position, earlier.anchor)?;
    assert_eq!(inclusion.siblings.len(), 6);
    assert!(view.path_bytes()? < full);
    println!(
        "65 public credits   1 retained note   {frontier_bytes} frontier bytes   {} path bytes   {full} index bytes   {encrypted} delivery bytes   {:?} including creation of 64 unrelated credits",
        view.path_bytes()?,
        elapsed
    );
    let spent = book.commit(vec![earlier])?;
    assert_eq!(
        spent.follow(spent.before, &owner, &view)?.unwrap().notes(),
        0
    );
    assert_eq!(book.tip().payouts[0].sats, amount);
    book.disconnect(spent.after)?;
    assert_eq!(book.tip().pool()?.root(), view.root());
    Ok(())
}
