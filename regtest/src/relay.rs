//! Collect fully signed transactions from the processes that hold them.
//! The test driver receives the expected witness ids before delivery. It knows
//! the scenario. The three relays see only their own hop of the fixed frames.
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Transaction, Wtxid,
    consensus::{deserialize, serialize},
};
use glyphteck_delivery::mix::{self, Mailbox, TRANSACTION_WIDTH as WIDTH};
use std::collections::BTreeMap;

fn packet(tx: &Transaction) -> Result<Vec<u8>> {
    let raw = serialize(tx);
    ensure!(raw.len() <= WIDTH - 4);
    let mut frame = vec![0; WIDTH];
    frame[..4].copy_from_slice(&(raw.len() as u32).to_le_bytes());
    frame[4..4 + raw.len()].copy_from_slice(&raw);
    Ok(frame)
}

fn send(route: &[u8], tx: &Transaction) -> Result<()> {
    mix::submit(route, &packet(tx)?)
}

/// The wallet can release only a transaction it produced for an approved
/// payment. The driver supplies a witness id and the batch address.
#[derive(Default)]
pub struct Outbox(BTreeMap<Wtxid, Transaction>);

impl Outbox {
    pub fn hold(&mut self, tx: Transaction) -> Result<Wtxid> {
        let id = tx.compute_wtxid();
        ensure!(self.0.insert(id, tx).is_none(), "duplicate pending spend");
        Ok(id)
    }
    pub fn release(&mut self, id: Wtxid, route: &[u8]) -> Result<()> {
        let tx = self.0.remove(&id).context("unknown pending spend")?;
        send(route, &tx)
    }
}

pub trait Source {
    fn submit(&self, id: Wtxid, route: Vec<u8>) -> Result<()>;
}

pub struct Pending<S> {
    source: S,
    pub id: Wtxid,
}

impl<S: Source> Pending<S> {
    pub fn new(source: S, id: Wtxid) -> Self {
        Self { source, id }
    }
    pub fn deliver(self) -> Result<Transaction> {
        deliver(vec![self])?.pop().context("missing transaction")
    }
}

// A joint payout is assembled from several witnesses. Only the assembler has
// the complete transaction, so it sends the final packet itself.
impl Source for Transaction {
    fn submit(&self, id: Wtxid, route: Vec<u8>) -> Result<()> {
        ensure!(id == self.compute_wtxid());
        send(&route, self)
    }
}

pub fn assembled(tx: Transaction) -> Result<Transaction> {
    let id = tx.compute_wtxid();
    Pending::new(tx, id).deliver()
}

/// Open a batch only when all signers are ready. Deliver only real transactions.
/// Restore the public dependency order after shuffling and require an exact set.
pub fn deliver<S: Source>(pending: Vec<Pending<S>>) -> Result<Vec<Transaction>> {
    let inbox = Mailbox::start(pending.len(), WIDTH)?;
    for item in &pending {
        item.source.submit(item.id, inbox.address())?;
    }
    let ordered = order(pending.into_iter().map(|p| p.id), inbox.collect()?)?;
    eprintln!(
        "relay delivered {} signed transactions in one batch",
        ordered.len()
    );
    Ok(ordered)
}

fn order(ids: impl Iterator<Item = Wtxid>, packets: Vec<Vec<u8>>) -> Result<Vec<Transaction>> {
    let mut arrivals = BTreeMap::new();
    for packet in packets {
        let (len, rest) = packet.split_first_chunk::<4>().context("missing length")?;
        let (raw, padding) = rest
            .split_at_checked(u32::from_le_bytes(*len) as usize)
            .context("short transaction")?;
        ensure!(padding.iter().all(|b| *b == 0));
        let tx: Transaction = deserialize(raw)?;
        ensure!(
            arrivals.insert(tx.compute_wtxid(), tx).is_none(),
            "repeated transaction"
        );
    }
    let ordered = ids
        .map(|id| arrivals.remove(&id).context("missing signed transaction"))
        .collect::<Result<Vec<_>>>()?;
    ensure!(arrivals.is_empty());
    Ok(ordered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{OutPoint, TxOut, Witness};

    #[test]
    fn shuffled_packets_return_in_payment_order_including_the_witness() -> Result<()> {
        let mut a = crate::spending(OutPoint::null(), vec![TxOut::NULL]);
        let mut b = a.clone();
        a.input[0].witness = Witness::from_slice(&[[1]]);
        b.input[0].witness = Witness::from_slice(&[[2]]);
        assert_eq!(a.compute_txid(), b.compute_txid());
        let ids = [a.compute_wtxid(), b.compute_wtxid()];
        let pending = order(ids.into_iter(), vec![packet(&b)?, packet(&a)?])?;
        assert_eq!(pending, [a.clone(), b.clone()]);
        assert!(order(ids.into_iter(), vec![packet(&a)?]).is_err());
        assert!(order(ids.into_iter(), vec![packet(&a)?, packet(&a)?]).is_err());
        Ok(())
    }
}
