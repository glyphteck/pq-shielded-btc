//! The issuer retains a separately recoverable signed close. Peers see only
//! the public invoice and the sealed payment until explicit claim release.
use super::*;
use crate::participant::wallet_seed;
use glyphteck_regtest::CoinHistory;

pub(super) fn create(store: &Store, payments: &[u64]) -> Result<()> {
    holder::issue(store, &wallet_seed(store)?, payments)?;
    Ok(())
}

pub(super) fn issue(store: &Store) -> Result<Reply> {
    let seed = store.existing("seed")?;
    let invoice = holder::issued(&seed)?;
    let (wallet, signer) = holder::receiver(store, &seed, &invoice)?;
    ensure!(
        OfflineInvoice::new(
            &wallet,
            &signer,
            invoice.envelope.payout,
            invoice.payments_sats(),
        )? == invoice,
        "different invoice owner"
    );
    issue_reply(&invoice)
}

fn issue_reply(invoice: &OfflineInvoice) -> Result<Reply> {
    Ok(Reply::Issue {
        issuer: hex::encode(invoice.envelope.payee.serialize()),
        invoice_id: hex::encode(invoice.id()?),
        invoice: hex::encode(invoice.envelope.encode().map_err(anyhow::Error::msg)?),
        payments_sats: invoice.payments_sats().to_vec(),
    })
}

pub(super) fn accept(
    store: &Store,
    node: &RegtestNode,
    invoice_id: &str,
    packet: &str,
) -> Result<Reply> {
    let seed = store.existing("seed")?;
    let invoice = holder::issued(&seed)?;
    let id = invoice.id()?;
    ensure!(hex::encode(id) == invoice_id, "wrong invoice");
    ensure!(packet.len() == 2 * (invoice.width() + OVERHEAD) && canonical_hex(packet));
    ensure!(node.height()? < MAX_HEIGHT, "no room to confirm a claim");
    let (wallet, signer) = holder::receiver(store, &seed, &invoice)?;
    let packet = hex::decode(packet)?;
    let received = invoice.receive_checked(node, holder::POLICY, &wallet, &signer, &packet)?;
    let (status, _) = pending(invoice_id.to_owned(), &received.exit)?;
    // This observation already checked the complete signed route. Read
    // the independent wallet copy with the on-disk unlock before replying.
    let checked = encode(&received.claim)?;
    seed.reopen()?.remember("claim", &id, || Ok(received.claim))?;
    let recovered = store.existing("seed")?;
    ensure!(holder::issued(&recovered)? == invoice, "invoice changed");
    check_saved(&recovered, &id, &checked)?;
    Ok(Reply::Accept(status))
}

fn saved(seed: &Backup, id: &[u8; 32]) -> Result<Option<(OfflineReceipt, Vec<u8>)>> {
    seed.reopen()?.recall("claim", id)
}

fn check_saved(seed: &Backup, id: &[u8; 32], checked: &[u8]) -> Result<()> {
    let copy = saved(seed, id)?.context("missing signed close")?;
    ensure!(encode(&copy)?.as_slice() == checked, "different signed close");
    Ok(())
}

pub(super) fn status(store: &Store, node: &RegtestNode) -> Result<Status> {
    Ok(inspect(store, node, None)?.0)
}

pub(super) fn claim(store: &Store, node: &RegtestNode, invoice_id: &str) -> Result<Reply> {
    let (_, tx) = inspect(store, node, Some(invoice_id))?;
    Ok(Reply::Claim(Signed::new(&tx.context("claim unavailable")?)))
}

fn inspect(
    store: &Store,
    node: &RegtestNode,
    expected: Option<&str>,
) -> Result<(Status, Option<Transaction>)> {
    let seed = store.existing("seed")?;
    let invoice = holder::issued(&seed)?;
    let digest = invoice.id()?;
    let id = hex::encode(digest);
    ensure!(expected.is_none_or(|value| value == id), "wrong invoice");
    let Some((receipt, sealed)) = saved(&seed, &digest)? else {
        return Ok((Status::new(State::Issued, Some(id), None), None));
    };
    ensure!(
        receipt.expected == pay(invoice.envelope.payout, total(invoice.payments_sats())?),
        "unexpected invoice payout"
    );
    let (ticket, path, review) = receipt.restore(&Wallet::from_backup(&seed)?, &sealed)?;
    let source = &receipt.source;
    if let Some(depth) = node.unspent_depth(source)? {
        if depth >= u32::from(review.refund_blocks) {
            return Ok((Status::new(State::RefundRace, Some(id), Some(0)), None));
        }
    } else {
        match node.coin_history(source)? {
            CoinHistory::Missing => {
                return Ok((Status::new(State::FundingUnconfirmed, Some(id), None), None));
            }
            CoinHistory::Spent(tx) if tx.compute_txid() != review.payout.point.txid => {
                return Ok((Status::new(State::LockSpent, Some(id), None), None));
            }
            CoinHistory::Spent(_) => {}
            CoinHistory::Unspent(_) => anyhow::bail!("branch changed"),
        }
    }
    let exit = ticket.inspect(node, &path)?;
    ensure!(exit.payout == review.payout);
    if let Some(output) = exit.confirmed {
        let status = Status::new(State::Paid, Some(id), None)
            .observe_output(&store.existing("payout")?, &exit.payout, output)?;
        return Ok((status, None));
    }
    let (status, tx) = pending(id, &exit)?;
    Ok((status, Some(tx.clone())))
}

fn pending(id: String, exit: &Exit) -> Result<(Status, &Transaction)> {
    ensure!(exit.confirmed.is_none() && exit.in_mempool == 0);
    let [(tx, _)] = exit.pending.as_slice() else {
        anyhow::bail!("expected a single claim")
    };
    let left = exit.blocks_before_refund.context("missing refund deadline")?;
    ensure!(left > 0, "refund race");
    Ok((Status::new(State::ClaimReady, Some(id), Some(left)), tx))
}

#[cfg(test)]
#[path = "../../../../tests/rounds/invoice_observer.rs"]
mod tests;
