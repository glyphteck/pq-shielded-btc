use super::*;
use crate::channel::tests::pair;
use crate::ledger::MAX_BATCH_SPENDS;
use glyphteck_delivery::local::decode;
use glyphteck_invoice::{MAX_INVOICE_BYTES, MAX_PAYMENTS, read};

#[test]
fn offline_quote_prices_separate_close_and_refund_branches() -> Result<()> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rounds/offline.json");
    let price = quote_offline(&path)?;
    let bill = price.costs;
    assert_eq!(price.sealed_bytes, 2 * WALLET_PACKET + OVERHEAD);
    assert_eq!(bill.locked_sats, 60_000 + bill.claim_sats);
    assert_eq!(price.returned_sats + bill.refund_sats, bill.locked_sats);
    assert_eq!(price.collected_sats + bill.sweep_sats, 40_000);
    assert_eq!(bill.refund_delay, 12);
    // Check the portable admission floor against a real stock sweep output.
    let dust = pay([0; 32], 0).script_pubkey.minimal_non_dust().to_sat();
    let minimum = bill.sweep_sats + dust;
    for sats in [minimum - 1, minimum] {
        let sweep = crate::settlement::funded(sats, Vec::new(), [0; 32], None);
        assert_eq!(sweep.is_ok(), sats == minimum);
        assert_eq!(total(&[sats]).is_ok(), sweep.is_ok());
    }
    assert_eq!(total(&[dust, bill.sweep_sats])?, minimum);
    assert!(total(&[dust - 1, bill.sweep_sats + 1]).is_err());
    assert!(funded_total(&[40_000], 40_500).is_err());
    assert!(funded_total(&[1, 39_999], 60_000).is_err());
    let invoice = OfflineInvoice::new(
        &Wallet::new(),
        &Backup::new(&pair().1.secret_bytes())?,
        [9; 32],
        &[15_000, 25_000],
    )?;
    let terms = invoice.terms(pair().0, [8; 32], bill.refund_delay);
    assert_eq!(terms.fee(false)?, bill.claim_sats);
    assert_eq!(terms.fee(true)?, bill.refund_sats);
    Ok(())
}

#[test]
fn offline_close_uses_neither_receiving_key() -> Result<()> {
    let wallet = Wallet::new();
    let key = wallet.close_key([9; 32]);
    let id = [3; 32];
    let path = vec![0, 3, 2];
    let sealed = seal_parcel(key.encapsulation_key(), &id, Zeroizing::new(path.clone()))?;
    assert!(open_parcel(&wallet.cold_decap_key(), &id, &sealed).is_none());
    assert!(open_parcel(&wallet.for_payout([9; 32]).cold_decap_key(), &id, &sealed).is_none());
    assert!(open_parcel(&wallet.close_key([8; 32]), &id, &sealed).is_none());
    let recovered = Wallet::restore(wallet.backup());
    let opened = open_parcel(&recovered.close_key([9; 32]), &id, &sealed).unwrap();
    assert_eq!(*opened, path);
    Ok(())
}

#[test]
fn offline_payment_binds_the_recipient_and_exact_request() -> Result<()> {
    let wallet = Wallet::new();
    let signer = Backup::new(&pair().1.secret_bytes())?;
    let invoice = OfflineInvoice::new(&wallet, &signer, [9; 32], &[10_000, 20_000])?;
    let terms = invoice.terms(pair().0, [8; 32], 24);
    let request: OfflineInvoice = decode(&encode(&invoice)?)?;
    request.check(&terms, 60_000)?;
    let issuer = hex::encode(terms.payee.serialize());
    let id = hex::encode(invoice.id()?);
    let wire = hex::encode(encode(&invoice)?);
    assert!(read(&issuer, &id, &wire).is_ok());
    assert!(read(&hex::encode(terms.payer.serialize()), &id, &wire).is_err());
    assert!(read(&issuer, &"00".repeat(32), &wire).is_err());
    assert!(read(&issuer, &id, &wire.to_uppercase()).is_err());
    assert!(read(&issuer, &id, &wire[..wire.len() - 1]).is_err());
    assert!(read(&issuer, &id, &format!("{wire}00")).is_err());
    let oversized = "00".repeat(MAX_INVOICE_BYTES + 1);
    assert!(read(&issuer, &id, &oversized).is_err());
    // Replace the zero deposit with a nonminimal postcard varint for zero.
    let mut noncanonical = encode(&invoice)?;
    assert_eq!(noncanonical[32], 0);
    noncanonical.insert(32, 0x80);
    assert!(read(&issuer, &id, &hex::encode(noncanonical)).is_err());
    // Even a matching pin cannot make an invalid public key or deposit valid.
    let reject = |bad: &OfflineInvoice| -> Result<()> {
        let pin = hex::encode(bad.id()?);
        ensure!(read(&issuer, &pin, &hex::encode(encode(bad)?)).is_err());
        Ok(())
    };
    let mut malformed = serde_json::to_value(&invoice)?;
    malformed["inbox"]["encryption"] = serde_json::json!([]);
    let unreadable: OfflineInvoice = serde_json::from_value(malformed)?;
    assert!(unreadable.check(&terms, 60_000).is_err());
    reject(&unreadable)?;
    let mut invalid = invoice.clone();
    invalid.envelope.inbox.encryption.fill(0xff);
    reject(&invalid)?;
    let mut prepaid = invoice.clone();
    prepaid.envelope.inbox.deposit_sats = 1;
    reject(&prepaid)?;
    assert!(request.check(&terms, 30_000).is_err());
    assert!(
        request
            .check(
                &Contract {
                    change: [9; 32],
                    ..terms
                },
                60_000
            )
            .is_err()
    );
    assert!(
        request
            .check(
                &Contract {
                    payout: [5; 32],
                    ..terms
                },
                60_000
            )
            .is_err()
    );
    assert!(
        request
            .check(
                &Contract {
                    release: Release::Preimage([6; 32]),
                    ..terms
                },
                60_000
            )
            .is_err()
    );
    let key = payment_with_change(&request.envelope.inbox)?.ek;
    let mut bytes = seal_parcel(
        &key,
        &request.id()?,
        Zeroizing::new(b"private offer".to_vec()),
    )?;
    let next = OfflineInvoice::new(&wallet, &signer, [3; 32], invoice.payments_sats())?;
    assert_ne!(invoice.envelope.inbox.owner, next.envelope.inbox.owner);
    assert_ne!(
        glyphteck_delivery::public_key(&key),
        glyphteck_delivery::public_key(&payment_with_change(&next.envelope.inbox)?.ek)
    );
    assert!(open_parcel(&wallet.cold_decap_key(), &request.id()?, &bytes).is_none());
    let original = wallet.for_payout(invoice.envelope.payout).cold_decap_key();
    let plain = open_parcel(&original, &request.id()?, &bytes).context("delivery lost")?;
    assert_eq!(&**plain, b"private offer");
    let other = Wallet::new();
    assert!(open_parcel(&other.cold_decap_key(), &request.id()?, &bytes).is_none());
    let changed = OfflineInvoice::new(&wallet, &signer, [9; 32], &[20_000, 10_000])?;
    assert!(read(&issuer, &id, &hex::encode(encode(&changed)?)).is_err());
    assert!(open_parcel(&original, &changed.id()?, &bytes).is_none());
    bytes.pop();
    assert!(open_parcel(&original, &request.id()?, &bytes).is_none());
    Ok(())
}

#[test]
fn offline_schedule_is_bounded_and_padded() -> Result<()> {
    let wallet = Wallet::new();
    let signer = Backup::new(&pair().1.secret_bytes())?;
    let issue = |list: &[u64]| OfflineInvoice::new(&wallet, &signer, [9; 32], list);
    for bad in [
        &[][..],
        &[0, 100_000],
        &[100_000, 0],
        &[1, 100_000],
        &[u64::MAX, 1],
        &[Amount::MAX_MONEY.to_sat(), 1],
        &[5_000; MAX_BATCH_SPENDS + 1],
    ] {
        assert!(issue(bad).is_err());
    }
    for count in [MAX_PAYMENTS, MAX_PAYMENTS + 1] {
        let invoice = issue(&vec![10_000; count])?;
        let admitted = read(
            &hex::encode(invoice.envelope.payee.serialize()),
            &hex::encode(invoice.id()?),
            &hex::encode(encode(&invoice)?),
        );
        assert_eq!(admitted.is_ok(), count == MAX_PAYMENTS);
    }
    let three = issue(&[10_000; 3])?;
    let four = issue(&[7_500; 4])?;
    assert_eq!(three.width(), four.width());
    assert_ne!(three.id()?, four.id()?);
    let delivery = payment_with_change(&three.envelope.inbox)?;
    let seal = |data: Vec<u8>| -> Result<Vec<u8>> {
        let frame = packet(&data, three.width())?;
        seal_parcel(&delivery.ek, &three.id()?, Zeroizing::new(frame))
    };
    let packet_a = seal(vec![3; 300])?;
    let packet_b = seal(vec![4; 17_001])?;
    assert_eq!(packet_a.len(), three.width() + OVERHEAD);
    assert_eq!(packet_a.len(), packet_b.len());
    let plain = open_parcel(
        &wallet.for_payout(three.envelope.payout).cold_decap_key(),
        &three.id()?,
        &packet_a,
    )
    .context("delivery lost")?;
    assert_eq!(unpack::<Vec<u8>>(&*plain)?, vec![3; 300]);
    Ok(())
}

#[test]
fn one_funding_review_binds_each_invoice_to_its_exact_lock() -> Result<()> {
    let input = Coin {
        point: bitcoin::OutPoint::null(),
        output: pay([250; 32], 15_000_000),
    };
    let policy = Policy {
        confirmations: 1,
        claim_blocks: 3,
    };
    let mut participants = Vec::new();
    for i in 1..=8 {
        let (payer, key) = pair();
        let invoice = OfflineInvoice::new(
            &Wallet::new(),
            &Backup::new(&pair().1.secret_bytes())?,
            [i; 32],
            &[150_000, 250_000],
        )?;
        let terms = invoice.terms(payer, [i + 8; 32], 12);
        participants.push((invoice, Backup::new(&key.secret_bytes())?, terms));
    }
    let mut orders = participants
        .iter()
        .map(|(invoice, signer, terms)| InvoiceOrder {
            invoice,
            signer,
            terms: *terms,
            capacity_sats: 1_400_000,
        })
        .collect::<Vec<_>>();
    let change = [249; 32];
    let single = InvoiceFunding::review(&input, &orders[..1], change, policy)?;
    let plan = InvoiceFunding::review(&input, &orders, change, policy)?;
    assert_eq!(plan.outputs().len(), orders.len() + 1);
    for (i, order) in orders.iter().enumerate() {
        assert_eq!(order.invoice.payments_sats(), &[150_000, 250_000]);
        assert_eq!(plan.outputs()[i], order.terms.funding(order.capacity_sats)?);
    }
    let sum: u64 = plan.outputs().iter().map(|o| o.value.to_sat()).sum();
    assert_eq!(sum + plan.fee_sats(), input.sats());
    assert_eq!(single.fee_sats() * orders.len() as u64, 17_920);
    assert_eq!(plan.fee_sats(), 2_842);
    plan.reserve()?;
    plan.reserve()?;
    assert!(single.reserve().is_err());
    let moved = InvoiceFunding::review(&input, &orders, [248; 32], policy)?;
    assert!(moved.reserve().is_err());

    // A later conflict must not reserve the fresh first channel.
    let (fresh, secret) = pair();
    let spare = Backup::new(&secret.secret_bytes())?;
    orders[0].terms.payer = fresh;
    orders[0].signer = &spare;
    let mixed = InvoiceFunding::review(&input, &orders, change, policy)?;
    assert!(mixed.reserve().is_err());
    InvoiceFunding::review(&input, &orders[..1], change, policy)?.reserve()?;
    orders[0].terms = participants[0].2;
    orders[0].signer = &participants[0].1;

    // The same parent outputs cannot authorize a different private schedule.
    let mut changed = participants[0].0.clone();
    changed.envelope.payments.reverse();
    orders[0].invoice = &changed;
    let revised = InvoiceFunding::review(&input, &orders, change, policy)?;
    assert!(revised.reserve().is_err());
    orders[0].invoice = &participants[0].0;
    let mut invalid = policy;
    invalid.claim_blocks = u16::MAX;
    assert!(InvoiceFunding::review(&input, &orders, change, invalid).is_err());
    assert!(InvoiceFunding::review(&input, &orders, [8; 32], policy).is_err());
    orders[7].signer = &participants[0].1;
    assert!(InvoiceFunding::review(&input, &orders, change, policy).is_err());
    orders[7].signer = &participants[7].1;
    orders[7].capacity_sats = 400_000;
    assert!(InvoiceFunding::review(&input, &orders, change, policy).is_err());
    Ok(())
}

#[test]
fn only_the_signed_parent_identifies_the_claim_and_refund() -> Result<()> {
    use crate::channel::recording::{Branches, only_payment, read_contract};
    use crate::chain::Chain;
    use glyphteck_regtest::round;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let history: Branches = round::read(&root.join("channel.json"))?;
    let blocks = Chain::decode(&history.funding)?;
    let input = Coin::at(&blocks[0].txdata[0], 0)?;
    let parent = only_payment(blocks.last().context("missing funding")?)?;
    let collected = Chain::decode(&history.collected)?;
    let expired = Chain::decode(&history.expired)?;
    let claim = only_payment(&collected[0])?;
    let refund = only_payment(expired.last().context("missing refund")?)?;
    let terms = read_contract(claim, expired.len().try_into()?)?;
    let capacity = parent.output[0].value.to_sat() - terms.fee(false)?;
    let change = crate::pqsb::destination(&parent.output[1])?;
    let expected = funding(&input, &[(terms, capacity)], change)?;
    let draft = spending(input.point, expected.clone());
    assert_ne!(parent.compute_txid(), draft.compute_txid());
    let locks = funding_plan::signed_locks(&input, &expected, parent)?;
    assert_eq!(locks, [Coin::at(parent, 0)?]);
    assert_eq!(locks[0].point, claim.input[0].previous_output);
    assert_eq!(locks[0].point, refund.input[0].previous_output);
    assert!(funding_plan::signed_locks(&input, &expected, &draft).is_err());
    let mut changed = expected;
    changed.swap(0, 1);
    assert!(funding_plan::signed_locks(&input, &changed, parent).is_err());
    Ok(())
}

// Fund the actual channel lock with a disposable sponsor. This isolates
// the proof and both journals from the one-use funding and collection signatures.
#[test]
#[ignore = "stock regtest, one fresh payment proof"]
fn a_lost_invoice_reply_reuses_the_exact_offer_while_funding_is_live() -> Result<()> {
    exercise_invoice_retry(&[400_000])
}

#[test]
#[ignore = "stock regtest, two fresh payment proofs"]
fn a_reopened_invoice_retains_one_close_for_both_increments() -> Result<()> {
    exercise_invoice_retry(&[150_000, 250_000])
}

fn exercise_invoice_retry(payments: &[u64]) -> Result<()> {
    use crate::{ledger::DepositKind, trial::Sponsor};
    use glyphteck_regtest::Engine;
    use std::time::Instant;

    // These calls are serial. Bound local requests, never wall time.
    fn measure<T>(
        node: &RegtestNode,
        stage: &str,
        budget: usize,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let before = node.rpc_posts();
        let rpc = node.rpc_time();
        let start = Instant::now();
        let output = run()?;
        let elapsed = start.elapsed();
        let posts = node.rpc_posts() - before;
        let transport = node.rpc_time() - rpc;
        eprintln!("{stage} {elapsed:?}   {posts} posts   {transport:?} in local RPC");
        ensure!((1..=budget).contains(&posts), "unexpected request count");
        Ok(output)
    }

    let (payer, secret) = pair();
    let sender = Wallet::new();
    let receiver = Wallet::new();
    let signer = Backup::new(&secret.secret_bytes())?;
    let counterparty = Backup::new(&pair().1.secret_bytes())?;
    let payout = Sponsor::generate();
    let change = Sponsor::generate();
    let amount = total(payments)?;
    let capacity = 1_400_000;
    let invoice = OfflineInvoice::new(&receiver, &counterparty, payout.destination(), payments)?;
    let terms = invoice.terms(payer, change.destination(), 12);
    let policy = Policy {
        confirmations: 1,
        claim_blocks: 3,
    };

    let node = RegtestNode::start(Engine::Stock)?;
    let source = Sponsor::generate();
    let funding_change = Sponsor::generate();
    node.mine(1, &source.address())?;
    node.mine_empty(bitcoin::blockdata::constants::COINBASE_MATURITY)?;
    let coin = Coin::at(&node.block(1)?.txdata[0], 0)?;
    let (parent, fee) = source.fund(
        &coin,
        &[terms.funding(capacity)?],
        funding_change.destination(),
    )?;
    let lock = Coin::at(&parent, 1)?;
    InvoiceOrder {
        invoice: &invoice,
        signer: &signer,
        terms,
        capacity_sats: capacity,
    }
    .retain_lock(&lock, policy)?;
    let at = node.height()? + 1;
    node.broadcast_and_mine(&parent, at, fee)?;
    let credit = sender.issue(capacity, DepositKind::Derived)?;
    let open = || terms.open(&node, policy, at, lock.clone(), credit.clone());

    let channel = open()?;
    let packet = measure(&node, "funded send", 4 + 8 * payments.len(), || {
        invoice.send(channel, &node, &sender, &signer)
    })?;
    ensure!(packet.len() == invoice.width() + OVERHEAD);

    // The committed packet cannot be released during a rollback. When
    // that exact funding returns, retry without issuing another payment.
    let held = open()?;
    node.check_rollback(at, |short| {
        ensure!(
            invoice
                .send(held, short, &sender, &signer)
                .is_err_and(|e| e.to_string() == "funding not confirmed")
        );
        Ok(())
    })?;
    let retry = open()?;
    let again = measure(&node, "sealed retry", 4, || {
        invoice.send(retry, &node, &sender, &signer)
    })?;
    ensure!(packet == again);

    let scans = node.history_scans();
    let (receipt, sealed) = measure(&node, "accept", 32, || {
        invoice.receive(&node, policy, &receiver, &counterparty, &again)
    })?;
    ensure!(node.history_scans() == scans && receipt.amount() == amount);
    let receiver = Wallet::restore(receiver.backup());
    let (reopened, retained) = measure(&node, "accept retry", 19, || {
        invoice.receive(&node, policy, &receiver, &counterparty, &packet)
    })?;
    ensure!(encode(&reopened)? == encode(&receipt)? && retained == sealed);
    ensure!(node.history_scans() == scans);
    let mut changed = policy;
    changed.claim_blocks += 1;
    ensure!(
        invoice
            .receive(&node, changed, &receiver, &counterparty, &packet)
            .is_err()
    );
    node.check_rollback(at, |short| {
        ensure!(
            invoice
                .receive(short, policy, &receiver, &counterparty, &packet)
                .is_err()
        );
        Ok(())
    })?;
    let (ticket, path, review) = receipt.restore(&receiver, &sealed)?;
    ensure!(review.payout.output == pay(payout.destination(), amount));

    // The same approved outgoing entry can be reopened while the lock
    // is live, but cannot be sent after the acceptance margin closes.
    let order = |previous, amount| -> Result<Order<'static>> {
        Ok(Order {
            previous,
            amount,
            recipient: payment_with_change(&invoice.envelope.inbox)?,
        })
    };
    let (_, saved) = open()?.resume_sender(&node, &signer, None)?;
    let mut advanced = open()?;
    let mut last = None;
    for &increment in payments {
        let request = order(advanced.paid_sats(), increment)?;
        let (next, sent_order, offer) = advanced.send(&node, &sender, &signer, request)?;
        advanced = next;
        last = Some((sent_order, offer));
    }
    ensure!(advanced.paid_sats() == amount && saved == last);
    let held_order = open()?;
    let held_packet = open()?;
    node.mine_empty(u32::from(terms.refund_blocks - policy.claim_blocks))?;
    let late = |err: anyhow::Error| err.to_string() == "insufficient time to confirm claim";
    ensure!(
        held_order
            .send(&node, &sender, &signer, order(0, payments[0])?)
            .is_err_and(late)
    );
    ensure!(
        advanced
            .send(&node, &sender, &signer, order(amount, payments[0])?)
            .is_err_and(late)
    );
    ensure!(
        invoice
            .send(held_packet, &node, &sender, &signer)
            .is_err_and(late)
    );
    ensure!(
        invoice
            .receive(&node, policy, &receiver, &counterparty, &packet)
            .is_err_and(late)
    );

    // Stopping new approvals must not strand an already accepted claim.
    ensure!(ticket.relay(&node, &path)?.in_mempool == 1);
    node.mine_empty(1)?;
    ensure!(node.unspent(&review.payout)?);
    ensure!(
        ticket.inspect(&node, &path)?.confirmed
            == Some(OutputState::Available { confirmations: 1 })
    );
    ensure!(
        invoice
            .receive(&node, policy, &receiver, &counterparty, &packet)
            .is_err()
    );
    node.stop()
}
