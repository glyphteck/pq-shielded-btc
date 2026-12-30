//! One explicitly reviewed parent for one or more independent invoices.
//! A shared parent links every lock. Each close and refund stays separate.
use super::*;
use crate::pqsb::{Key, Request, fee, verify_payment};
use glyphteck_delivery::recovery::Record;

/// Authenticate the invoice and review its ordered amounts with the payer.
/// Each order needs a fresh channel key and a fresh return destination.
pub struct InvoiceOrder<'a> {
    pub invoice: &'a OfflineInvoice,
    pub signer: &'a Backup,
    pub terms: Contract,
    pub capacity_sats: u64,
}

/// An immutable review. The caller chooses the order of the visible outputs.
/// Only the last output is funding change.
pub struct InvoiceFunding<'a> {
    input: &'a Coin,
    orders: &'a [InvoiceOrder<'a>],
    draft: Transaction,
    policy: Policy,
}

pub(super) fn check_delay(policy: Policy, delay: u16) -> Result<()> {
    ensure!(
        policy.confirmations > 0
            && policy.claim_blocks > 0
            && u32::from(delay) > u32::from(policy.confirmations) + u32::from(policy.claim_blocks),
        "too little time to collect"
    );
    Ok(())
}

const FINAL: &str = "invoice-lock";

// The parent signer can select a different sequence or lock time. Only
// derive lock outpoints after checking the actual signed transaction.
pub(super) fn signed_locks(
    input: &Coin,
    outputs: &[TxOut],
    parent: &Transaction,
) -> Result<Vec<Coin>> {
    verify_payment(input, parent, outputs)?;
    let (_, locks) = outputs.split_last().context("missing funding change")?;
    let txid = parent.compute_txid();
    locks
        .iter()
        .enumerate()
        .map(|(i, output)| {
            Ok(Coin {
                point: bitcoin::OutPoint::new(txid, u32::try_from(i)?),
                output: output.clone(),
            })
        })
        .collect()
}

impl InvoiceOrder<'_> {
    // A restarted signer must reopen its original refund and invoice.
    pub(super) fn retain_lock(&self, lock: &Coin, policy: Policy) -> Result<Transaction> {
        ensure!(
            lock.output == self.terms.funding(self.capacity_sats)?,
            "wrong lock"
        );
        let request = encode(&(self.invoice.id()?, self.terms, lock, policy))?;
        self.signer.reopen()?.remember(FINAL, &request, || {
            let key = self.terms.payer_key(self.signer)?;
            let refund = self.terms.refund(lock, &key)?;
            self.terms.retain_refund(self.signer, lock, &refund)?;
            Ok(())
        })?;
        let (ticket, bytes) = RefundTicket::restore(self.signer, lock)?;
        Ok(ticket.open(&bytes)?.1)
    }
}

pub(super) fn approved(
    signer: &Backup,
    invoice: [u8; 32],
    terms: Contract,
    lock: &Coin,
    policy: Policy,
) -> Result<Option<Record>> {
    let record = signer.reopen()?;
    let request = encode(&(invoice, terms, lock, policy))?;
    if record.recall::<()>(FINAL, &request)?.is_none() {
        return Ok(None);
    }
    RefundTicket::restore(signer, lock)?;
    Ok(Some(record))
}

impl<'a> InvoiceFunding<'a> {
    /// Validate every request before committing a one-use funding key.
    pub fn review(
        input: &'a Coin,
        orders: &'a [InvoiceOrder<'a>],
        change: [u8; 32],
        policy: Policy,
    ) -> Result<Self> {
        let mut channels = Vec::with_capacity(orders.len());
        for order in orders {
            check_delay(policy, order.terms.refund_blocks)?;
            order.invoice.check(&order.terms, order.capacity_sats)?;
            order.terms.payer_key(order.signer)?;
            channels.push((order.terms, order.capacity_sats));
        }
        let outputs = funding(input, &channels, change)?;
        check_collection(outputs[orders.len()].value.to_sat()).context("uncollectable change")?;
        Ok(Self {
            input,
            orders,
            draft: spending(input.point, outputs),
            policy,
        })
    }

    pub fn outputs(&self) -> &[TxOut] {
        &self.draft.output
    }

    pub fn fee_sats(&self) -> u64 {
        fee(self.outputs())
    }

    // Bind the exact funding input, ordered outputs, private invoice and
    // policy before using the one-time key. Never guess the final txid.
    pub(super) fn reserve(&self) -> Result<()> {
        const SLOT: &str = "invoice-parent";
        let parent = hash_domain(
            b"invoice-funding/v1",
            &[&encode(&(self.input, self.outputs()))?],
        );
        let mut approvals = Vec::with_capacity(self.orders.len());
        for (i, order) in self.orders.iter().enumerate() {
            let record = order.signer.reopen()?;
            let request = encode(&(parent, i, order.invoice.id()?, order.terms, self.policy))?;
            if record.recall::<()>(SLOT, &request)?.is_none() {
                approvals.push((record, request));
            }
        }
        // A conflict with a later lock must leave all fresh signers reusable.
        for (record, request) in approvals {
            record.remember(SLOT, &request, || Ok(()))?;
        }
        Ok(())
    }

    /// Call only after local approval. Keep each signer and its live journal.
    /// Reopening an interrupted signing uses the original input decision.
    /// No parent is returned until every refund is saved and can be restored.
    /// Keep the ordered refunds private. Only the parent funds the locks.
    pub fn sign(&self, source: Backup) -> Result<(Transaction, Vec<Transaction>)> {
        let intent = Request::new(self.input, &self.draft).intent()?;
        ensure!(
            source.reopen()?.signing_state_for(&intent)?.is_some(),
            "funding input already committed"
        );
        let owner = Key::restore(source)?;
        ensure!(
            owner.address() == crate::pqsb::destination(&self.input.output)?,
            "wrong funding key"
        );
        self.reserve()?;
        let parent = owner.sign(self.input, self.outputs().to_vec())?;
        let locks = signed_locks(self.input, self.outputs(), &parent)?;
        ensure!(locks.len() == self.orders.len(), "unexpected lock count");
        let refunds = self
            .orders
            .iter()
            .zip(locks)
            .map(|(order, lock)| order.retain_lock(&lock, self.policy))
            .collect::<Result<_>>()?;
        Ok((parent, refunds))
    }
}
