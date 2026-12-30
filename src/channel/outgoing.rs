//! Save an outgoing authorization before exposing it to transport.
//! The caller approves the previous cumulative amount as well as the
//! increment. A retry cannot silently become the next payment.
use super::receipt::{binding, signer};
use super::*;
use glyphteck_delivery::{local::encode, public_key, recovery::Backup};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub struct Order<'a> {
    pub previous: u64,
    pub amount: u64,
    pub recipient: Delivery<'a>,
}

/// Retain independently of the signer's encrypted journal. This records
/// authorization only. The recipient may not yet have seen the offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sent {
    pub previous: u64,
    pub paid: u64,
    digest: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct Issued {
    request: [u8; 32],
    amount: u64,
    offer: Offer,
}

fn slot(previous: u64) -> String {
    format!("outgoing-{previous}")
}

impl Issued {
    fn receipt(&self, source: &Coin, previous: u64) -> Result<Sent> {
        let paid = previous
            .checked_add(self.amount)
            .context("payment overflow")?;
        ensure!(paid > previous, "empty authorization");
        let digest = hash_domain(
            b"issued-channel-payment/v1",
            &[
                &binding(source),
                &previous.to_le_bytes(),
                &paid.to_le_bytes(),
                &self.request,
                &self.offer.payment,
                &self.offer.signature,
            ],
        );
        Ok(Sent {
            previous,
            paid,
            digest,
        })
    }
}

impl Contract {
    pub(super) fn payer_key(&self, key: &Backup) -> Result<SecretKey> {
        let secret = signer(key)?;
        ensure!(
            PublicKey::from_secret_key(&Secp256k1::new(), &secret) == self.payer,
            "wrong payer"
        );
        Ok(secret)
    }
}

impl Channel {
    /// Single writer per lock. Reopening at the same previous balance and
    /// sending the identical order returns the original proof and signature.
    /// A changed order is rejected even when its amount is the same.
    pub fn send(
        mut self,
        node: &RegtestNode,
        payer: &Wallet,
        key: &Backup,
        order: Order<'_>,
    ) -> Result<(Self, Sent, Offer)> {
        let Order {
            previous,
            amount,
            recipient,
        } = order;
        ensure!(self.paid == previous, "outgoing balance changed");
        let secret = self.contract.payer_key(key)?;
        let input = Zeroizing::new(encode(&(
            self.ledger.pool(),
            self.ledger.tree().root(),
            previous,
            amount,
            payer.owner(),
            recipient.owner,
            public_key(&recipient.ek),
            recipient.size,
            recipient.attachment,
        ))?);
        let request = hash_domain(b"channel-order/v1", &[input.as_slice()]);
        let entry = key
            .reopen()?
            .remember(&slot(previous), &binding(&self.source), || {
                let offer = self.offer(node, payer, &secret, recipient, amount)?;
                Ok(Issued {
                    request,
                    amount,
                    offer,
                })
            })?;
        ensure!(
            entry.request == request && entry.amount == amount,
            "different outgoing order"
        );
        let receipt = entry.receipt(&self.source, previous)?;
        self.record_outgoing(node, &entry.offer, amount)?;
        ensure!(self.paid == receipt.paid);
        Ok((self, receipt, entry.offer))
    }

    /// Rebuild the payer's ledger from a freshly checked lock. Return
    /// the last exact offer, including one saved before a lost response.
    pub fn resume_sender(
        mut self,
        node: &RegtestNode,
        key: &Backup,
        retained: Option<Sent>,
    ) -> Result<(Self, Option<(Sent, Offer)>)> {
        ensure!(self.paid == 0, "expected fresh channel");
        self.contract.payer_key(key)?;
        let record = key.reopen()?;
        let source = binding(&self.source);
        let mut seen = retained.is_none();
        let mut last = None;
        while let Some(entry) = record.recall::<Issued>(&slot(self.paid), &source)? {
            let receipt = entry.receipt(&self.source, self.paid)?;
            self.record_outgoing(node, &entry.offer, entry.amount)?;
            ensure!(self.paid == receipt.paid);
            seen |= retained == Some(receipt);
            last = Some((receipt, entry.offer));
        }
        ensure!(seen, "missing outgoing authorization");
        self.ready(node)?;
        Ok((self, last))
    }
}
