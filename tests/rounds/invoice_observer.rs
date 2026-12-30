use super::*;
use crate::channel::recording::{Branches, only_payment, read_contract};
use crate::chain::Chain;
use glyphteck_regtest::round;
use std::time::Instant;

/// Emit just the synthetic request and expected terms for other readers.
/// The two local test keys never appear in the output.
#[test]
fn issued_invoice_has_one_portable_review() -> Result<()> {
    let wallet = Wallet::restore(Zeroizing::new([41; 32]));
    let signer = Backup::new(&[42; 32])?;
    let payout = [43; 32];
    let payments = [150_000, 250_000];
    let issued = OfflineInvoice::new(&wallet, &signer, payout, &payments)?;
    let Reply::Issue {
        issuer,
        invoice_id,
        invoice,
        payments_sats,
    } = issue_reply(&issued)?
    else {
        anyhow::bail!("expected the issued invoice")
    };
    assert_eq!(payments_sats, payments);
    assert_eq!(hex::decode(&invoice)?, encode(&issued)?);
    let (envelope, total) = glyphteck_invoice::read(&issuer, &invoice_id, &invoice)
        .map_err(anyhow::Error::msg)?;
    ensure!(envelope == issued.envelope);
    assert_eq!(total, 400_000);
    let vector = serde_json::json!({
        "request": {
            "network": "REGTEST", "issuer": issuer, "invoiceId": invoice_id, "invoice": invoice,
        },
        "expected": {
            "network": "REGTEST", "issuer": issuer, "invoiceId": invoice_id,
            "paymentsSats": payments_sats, "totalSats": total,
            "payoutScript": hex::encode(pay(payout, total).script_pubkey.as_bytes()),
        },
    });
    println!("{vector}");
    Ok(())
}

fn branch(funding: &[String], after: &[String]) -> Result<Branch> {
    let blocks = [funding, after].concat();
    let last = blocks.last().context("missing block")?;
    let tip = Chain::decode(std::slice::from_ref(last))?[0].block_hash();
    Ok(Branch {
        height: blocks.len().try_into()?,
        tip: tip.to_string(),
        blocks,
    })
}

// The recording contains a real signed close but no invoice or wallet.
// Use its receipt digest as a local slot in a disposable recovery record.
fn recover_claim(node: &RegtestNode, lock: &Coin, tx: &Transaction, delay: u16) -> Result<()> {
    let terms = read_contract(tx, delay)?;
    let route = exit::Route::single(&terms, lock, holder::POLICY, tx.clone())?;
    let (ticket, path) = route.ticket(node)?;
    let receipt = OfflineReceipt {
        source: lock.clone(),
        expected: tx.output[0].clone(),
        ticket,
    };
    let slot = receipt.id()?;
    let seed = Backup::new(Wallet::new().backup().as_slice())?;
    let wallet = Wallet::from_backup(&seed)?;
    let sealed = seal_parcel(
        wallet.close_key(terms.payout).encapsulation_key(),
        &slot,
        Zeroizing::new(path),
    )?;
    let claim = (receipt, sealed);
    let mut checked = encode(&claim)?;
    seed.reopen()?.remember("claim", &slot, || Ok(claim))?;
    drop(wallet);
    check_saved(&seed, &slot, &checked)?;
    checked.truncate(checked.len() - 1);
    ensure!(check_saved(&seed, &slot, &checked).is_err());
    let (copy, bytes) = saved(&seed, &slot)?.context("lost signed close")?;
    let (ticket, path, review) = copy.restore(&Wallet::from_backup(&seed)?, &bytes)?;
    let mut exit = ticket.inspect(node, &path)?;
    ensure!(exit.payout == review.payout);
    let (status, claim) = pending(hex::encode(slot), &exit)?;
    ensure!(claim == tx && status.state == State::ClaimReady && status.available_sats == 0);
    ensure!(status.blocks_before_refund == Some(u32::from(delay) - 1));
    exit.pending.clear();
    exit.in_mempool = 1;
    ensure!(exit.unconfirmed() == 1 && pending(hex::encode(slot), &exit).is_err());
    Ok(())
}

#[test]
#[ignore = "disconnected stock Core, public channel blocks only"]
fn only_an_exact_prefix_keeps_the_invoice_observer() -> Result<()> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let history: Branches = round::read(&root.join("channel.json"))?;
    let funded = branch(&history.funding, &[])?;
    let paid = branch(&history.funding, &history.collected[..1])?;
    let waiting = branch(&history.funding, &history.expired[..1])?;
    let refunded = branch(&history.funding, &history.expired)?;
    ensure!(paid.height == waiting.height && paid.tip != waiting.tip);
    let funding = Chain::decode(&history.funding)?;
    let collected = Chain::decode(&history.collected)?;
    let expired = Chain::decode(&history.expired)?;
    let parent = only_payment(funding.last().context("missing funding")?)?;
    let lock = Coin::at(parent, 0)?;
    let claim = only_payment(&collected[0])?;
    let refund = only_payment(expired.last().context("missing refund")?)?;
    let payout = Coin::at(claim, 0)?;
    let returned = Coin::at(refund, 0)?;

    let live_lock = |node: &RegtestNode| {
        let before = node.rpc_posts();
        ensure!(node.unspent(&lock)?);
        Ok((before, node.rpc_posts()))
    };
    let mut reader = Observer::default();
    let start = Instant::now();
    let (started, first) = reader.observe(&funded, live_lock)?;
    let cold = start.elapsed();
    let start = Instant::now();
    let (again, after) = reader.observe(&funded, live_lock)?;
    let warm = start.elapsed();
    // The two calls between observations must be exactly the post- and
    // pre-operation tip checks. No second import or cached wallet result.
    ensure!(first == started + 1 && again == first + 2 && after == again + 1);

    let appended = reader.observe(&paid, |node| {
        let posts = node.rpc_posts();
        ensure!(node.confirmed_spend(&lock)?.as_ref() == Some(claim));
        ensure!(node.unspent(&payout)?);
        Ok(posts)
    })?;
    // Two surrounding tip checks, one submission, the selected tip, two
    // batched reads and the final tip check on the new range.
    ensure!(appended == after + 7);
    reader.observe(&waiting, |node| {
        ensure!(node.unspent(&lock)? && !node.unspent(&payout)?);
        ensure!(node.pending_spends(&[lock.point])?.spender(lock.point).is_none());
        Ok(())
    })?;
    reader.observe(&refunded, |node| {
        ensure!(node.confirmed_spend(&lock)?.as_ref() == Some(refund));
        ensure!(node.unspent(&returned)? && !node.unspent(&payout)?);
        Ok(())
    })?;
    reader.observe(&funded, |node| {
        ensure!(node.unspent(&lock)? && !node.unspent(&returned)?);
        ensure!(node.pending_spends(&[lock.point])?.spender(lock.point).is_none());
        recover_claim(node, &lock, claim, history.expired.len().try_into()?)
    })?;

    // Reject a stale pin on a warm request. After shutdown the same
    // public history must work again, but the pin alone is insufficient.
    let mut stale = branch(&history.funding, &[])?;
    stale.tip = paid.tip;
    let never = |_: &RegtestNode| -> Result<()> { panic!("accepted different history") };
    ensure!(reader.observe(&stale, never).is_err());
    reader.stop()?;
    let moved = reader.observe(&funded, |node| {
        ensure!(node.unspent(&lock)?);
        node.submit_block(&history.collected[0])
    });
    ensure!(moved.is_err_and(|error| error.to_string() == "branch changed"));
    ensure!(
        reader
            .observe(&funded, never)
            .is_err_and(|error| error.to_string() == "observer tip changed")
    );
    reader.stop()?;
    let mut reader = Observer::default();
    let start = Instant::now();
    let (reopened, last) = reader.observe(&funded, live_lock)?;
    let restart = start.elapsed();
    ensure!(last == reopened + 1);
    // Each callback samples before the final tip check. Cold and restarted
    // counts include startup. The extension delta stops before the lookup.
    eprintln!(
        "live lock cold {cold:?} {} posts, warm {warm:?} {} posts, restart {restart:?} {} posts",
        first + 1,
        after - first,
        last + 1
    );
    eprintln!(
        "same prefix {} tip checks, {} lookup, append one block {} posts between operations",
        again - first,
        after - again,
        appended - after
    );
    let mut changed = funded;
    changed.blocks.swap(0, 1);
    ensure!(reader.observe(&changed, never).is_err());
    reader.stop()
}
