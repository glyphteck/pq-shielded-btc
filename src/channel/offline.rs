//! The receiver authenticates one private invoice and can disconnect.
//! The sender delivers one sealed sequence of payments. Only the final
//! balance gets a receiver signature. No partial balance can be released.
use super::*;
use crate::{
    joint::WALLET_PACKET,
    ledger::{Envelope, Origin},
    payments::payment_with_change,
    settlement::check_collection,
};
use glyphteck_delivery::{
    local::{encode, packet, unpack},
    open_parcel,
    recovery::Backup,
    seal_parcel,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
pub(crate) mod demo;
mod funding_plan;
pub use funding_plan::{InvoiceFunding, InvoiceOrder};
mod holder;
mod stdio;
pub use stdio::serve_invoice;

const OVERHEAD: usize =
    glyphteck_delivery::MLKEM768_CT_LEN + glyphteck_delivery::NONCE + glyphteck_delivery::MAC;

/// Use a fresh channel key, inbox and independently recoverable payout
/// script for every invoice. The payer and payee agree the ordered amounts.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OfflineInvoice {
    envelope: glyphteck_invoice::Envelope,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Parcel {
    terms: Contract,
    source: Coin,
    credit: Vec<u8>,
    offers: Vec<Offer>,
}

/// Keep this locally approved receipt separately from the sealed close.
/// It discloses the funding output and final payout. A claim is not final
/// until confirmed. Only the selected chain establishes the refund deadline.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineReceipt {
    source: Coin,
    expected: TxOut,
    ticket: Ticket,
}

// Only the claim is durable. The inspection belongs to this observation.
struct CheckedClaim {
    claim: (OfflineReceipt, Vec<u8>),
    exit: Exit,
}

fn total(payments: &[u64]) -> Result<u64> {
    glyphteck_invoice::channel_total(payments, crate::ledger::MAX_BATCH_SPENDS)
        .map_err(anyhow::Error::msg)
}

fn funded_total(payments: &[u64], capacity: u64) -> Result<u64> {
    let amount = total(payments)?;
    check_return(amount, capacity)?;
    Ok(amount)
}

fn check_return(amount: u64, capacity: u64) -> Result<()> {
    let change = capacity
        .checked_sub(amount)
        .context("insufficient capacity")?;
    check_collection(change).context("uncollectable return")
}

fn width(count: usize) -> usize {
    count.next_power_of_two() * WALLET_PACKET
}

impl OfflineInvoice {
    pub fn new(
        wallet: &Wallet,
        signer: &Backup,
        payout: [u8; 32],
        payments: &[u64],
    ) -> Result<Self> {
        total(payments)?;
        let key = receipt::signer(signer)?;
        Ok(Self {
            envelope: glyphteck_invoice::Envelope {
                inbox: wallet.for_payout(payout).payment_invoice(0),
                payee: PublicKey::from_secret_key(&Secp256k1::new(), &key),
                payout,
                payments: payments.to_vec(),
            },
        })
    }

    /// Authenticate the invoice with the payee before authorizing funding.
    /// This also binds the order of the private amounts.
    pub fn id(&self) -> Result<[u8; 32]> {
        self.envelope.id().map_err(anyhow::Error::msg)
    }

    pub fn payments_sats(&self) -> &[u64] {
        &self.envelope.payments
    }

    // Pad every group to a public power-of-two bucket of existing wallet
    // frames. Timing, bucket and transport metadata can still be visible.
    fn width(&self) -> usize {
        width(self.payments_sats().len())
    }

    pub fn terms(&self, payer: PublicKey, change: [u8; 32], refund_blocks: u16) -> Contract {
        Contract {
            payer,
            payee: self.envelope.payee,
            payout: self.envelope.payout,
            change,
            refund_blocks,
            release: Release::Mutual,
        }
    }

    fn check(&self, terms: &Contract, capacity: u64) -> Result<(u64, Delivery<'static>)> {
        terms.funding(capacity)?;
        ensure!(
            *terms == self.terms(terms.payer, terms.change, terms.refund_blocks)
                && self.envelope.inbox.deposit_sats == 0,
            "wrong invoice terms"
        );
        Ok((
            funded_total(self.payments_sats(), capacity)?,
            payment_with_change(&self.envelope.inbox)?,
        ))
    }

    /// The sender needs only the authenticated invoice. Bind the entire
    /// payment sequence before issuing the first incremental authorization.
    pub fn send(
        &self,
        mut channel: Channel,
        node: &RegtestNode,
        payer: &Wallet,
        signer: &Backup,
    ) -> Result<Vec<u8>> {
        let terms = channel.contract;
        let source = channel.source.clone();
        let (_, recipient) = self.check(&terms, channel.ledger.balance())?;
        let [note] = channel.ledger.notes() else {
            anyhow::bail!("expected a fresh channel")
        };
        let Origin::Deposit(opening) = &note.origin else {
            anyhow::bail!("missing opening credit")
        };
        let credit = opening.encode()?;
        let id = self.id()?;
        let binding = encode(&(id, terms, &source, &credit))?;
        terms.payer_key(signer)?;
        let record = funding_plan::approved(signer, id, terms, &source, channel.policy)?
            .context("missing approved invoice lock")?;
        record.remember("order", &binding, || Ok(()))?;
        channel.ready(node)?;
        record.remember("sealed-payment", &binding, || {
            let mut offers = Vec::new();
            for &amount in self.payments_sats() {
                let order = Order {
                    previous: channel.paid_sats(),
                    amount,
                    recipient: recipient.clone(),
                };
                let (next, _, offer) = channel.send(node, payer, signer, order)?;
                channel = next;
                offers.push(offer);
            }
            let plain = packet(
                &Parcel {
                    terms,
                    source,
                    credit,
                    offers,
                },
                self.width(),
            )?;
            seal_parcel(&recipient.ek, &id, Zeroizing::new(plain))
        })
    }

    /// Authenticate each amount, note opening, spend proof and payer
    /// authorization locally. Only a complete sequence can yield a receipt.
    pub fn receive(
        &self,
        node: &RegtestNode,
        policy: Policy,
        wallet: &Wallet,
        signer: &Backup,
        bytes: &[u8],
    ) -> Result<(OfflineReceipt, Vec<u8>)> {
        Ok(self.receive_checked(node, policy, wallet, signer, bytes)?.claim)
    }

    fn receive_checked(
        &self,
        node: &RegtestNode,
        policy: Policy,
        wallet: &Wallet,
        signer: &Backup,
        bytes: &[u8],
    ) -> Result<CheckedClaim> {
        let payout = self.envelope.payout;
        let payments = self.payments_sats();
        ensure!(
            Self::new(wallet, signer, payout, payments)? == *self,
            "wrong receiving wallet"
        );
        ensure!(
            bytes.len() == self.width() + OVERHEAD,
            "wrong delivery width"
        );
        let id = self.id()?;
        let receiving = wallet.for_payout(payout);
        let plain =
            open_parcel(&receiving.cold_decap_key(), &id, bytes).context("unreadable payment")?;
        let Parcel {
            terms,
            source,
            credit,
            offers,
        } = unpack(&*plain)?;
        drop(plain);
        let Envelope::Deposit(credit) = Envelope::decode(&credit)? else {
            anyhow::bail!("expected opening credit")
        };
        let (amount, _) = self.check(&terms, credit.sats)?;
        ensure!(offers.len() == payments.len(), "incomplete payment sequence");
        let tip = node.tip()?;
        let depth = node
            .unspent_depth(&source)?
            .context("missing channel lock")?;
        let at = tip
            .0
            .checked_sub(depth)
            .and_then(|h| h.checked_add(1))
            .context("invalid lock depth")?;
        let mut channel = terms.open(node, policy, at, source.clone(), credit)?;
        let request = hash_domain(b"offline-accept/v1", &[&id, bytes, &encode(&policy)?]);
        let (receipt, sealed): (OfflineReceipt, Vec<u8>) =
            signer.reopen()?.remember("accepted", &request, || {
                // Verify every increment before recording the only signed close.
                // An exact retry reopens that decision. Chain checks stay live.
                let view = receiving.incoming_view();
                let (last, earlier) = offers.split_last().context("missing payment")?;
                for (offer, &sats) in earlier.iter().zip(payments) {
                    let (window, paid, _) = channel.incoming(&view, offer, sats)?;
                    window.apply(&mut channel.ledger, tip.0)?;
                    channel.paid = paid;
                }
                let tx = channel.validate_and_accept(
                    node,
                    &view,
                    &receipt::signer(signer)?,
                    last,
                    payments[earlier.len()],
                )?;
                ensure!(channel.paid_sats() == amount, "wrong payment total");
                let (ticket, path) =
                    exit::Route::single(&terms, &source, policy, tx)?.ticket(node)?;
                let receipt = OfflineReceipt {
                    source: source.clone(),
                    expected: pay(payout, amount),
                    ticket,
                };
                let sealed = seal_parcel(
                    wallet.close_key(payout).encapsulation_key(),
                    &receipt.id()?,
                    Zeroizing::new(path),
                )?;
                Ok((receipt, sealed))
            })?;
        ensure!(
            receipt.source == source && receipt.expected == pay(payout, amount),
            "wrong saved payment"
        );
        let (ticket, path, review) = receipt.restore(wallet, &sealed)?;
        let exit = ticket.inspect(node, &path)?;
        ensure!(exit.payout == review.payout && exit.unconfirmed() == 1);
        channel.ready(node)?;
        ensure!(node.tip()? == tip, "payment branch changed");
        Ok(CheckedClaim {
            claim: (receipt, sealed),
            exit,
        })
    }
}

impl OfflineReceipt {
    fn id(&self) -> Result<[u8; 32]> {
        Ok(hash_domain(b"offline-receipt/v1", &[&encode(self)?]))
    }

    pub fn amount(&self) -> u64 {
        self.expected.value.to_sat()
    }

    /// Wallet backup, approved receipt and sealed close are enough to
    /// recover and verify the signed claim without a node, proof or channel
    /// signer. Recheck the selected branch with Ticket::inspect before relay.
    /// Spending the resulting output still needs its own one-use key.
    pub fn restore(&self, wallet: &Wallet, sealed: &[u8]) -> Result<(Ticket, Vec<u8>, ExitReview)> {
        ensure!(sealed.len() <= Ticket::LIMIT + OVERHEAD, "oversized claim");
        let payout = crate::pqsb::destination(&self.expected)?;
        let mut path = open_parcel(&wallet.close_key(payout), &self.id()?, sealed)
            .context("unreadable claim")?;
        let review =
            self.ticket
                .review(&path, std::slice::from_ref(&self.source), &self.expected)?;
        ensure!(review.transactions == 1, "unexpected claim chain");
        Ok((self.ticket, std::mem::take(&mut *path), review))
    }
}

#[cfg(test)]
#[path = "../../tests/rounds/offline.rs"]
mod tests;
