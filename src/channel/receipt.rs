//! A payee keeps complete claims private. Every strictly higher balance
//! occupies an immutable encrypted slot addressed by the preceding balance.
//! Keep the newest receipt separately to detect a lost or truncated log.
//! Restoring *both* to an earlier point is outside this storage model.
use super::*;
use bitcoin::consensus::serialize;
use glyphteck_delivery::recovery::Backup;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    previous: u64,
    pub paid: u64,
    claim: bitcoin::Wtxid,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
enum Entry {
    Payment { offer: Offer, claim: Transaction },
    // Occupies the same immutable successor slot as the next payment.
    // A close and a later update must never both become durable.
    Closed(Receipt),
}

fn slot(previous: u64) -> String {
    format!("claim-{previous}")
}

pub(super) fn binding(source: &Coin) -> Vec<u8> {
    let mut bytes = b"glyphteck/channel/v1\0".to_vec();
    bytes.extend(serialize(&source.point));
    bytes.extend(serialize(&source.output));
    bytes
}

pub(super) fn signer(key: &Backup) -> Result<SecretKey> {
    Ok(SecretKey::from_slice(&key.reopen()?.recover()?)?)
}

/// A pending close inside the local mempool still needs confirmation.
pub struct Claim {
    pub transaction: Transaction,
    pub in_mempool: bool,
    /// Blocks still available to confirm before the payer can also refund.
    pub blocks_before_refund: u32,
}

impl Receipt {
    fn for_claim(previous: u64, tx: &Transaction) -> Result<Self> {
        let paid = tx.output.first().context("missing payee")?.value.to_sat();
        ensure!(paid > previous, "payment must increase the claim");
        Ok(Self {
            previous,
            paid,
            claim: tx.compute_wtxid(),
        })
    }

    /// Recover the actual signed close without reopening the payer's
    /// credit, replaying private proofs or creating any new signature.
    /// Exporting a signed close permanently ends updates in this journal.
    /// A reduced closing window is urgent. It cannot admit another payment.
    pub fn collect(
        &self,
        node: &RegtestNode,
        contract: &Contract,
        source: &Coin,
        policy: Policy,
        key: &Backup,
    ) -> Result<Claim> {
        let record = key.reopen()?;
        let id = binding(source);
        let entry: Entry = record
            .recall(&slot(self.previous), &id)?
            .context("missing claim")?;
        let Entry::Payment { claim: tx, .. } = entry else {
            anyhow::bail!("expected a payment")
        };
        ensure!(
            Self::for_claim(self.previous, &tx)? == *self,
            "unrecognized receipt"
        );

        let blocks_before_refund = policy.closing(node, source, contract.refund_blocks)?;
        ensure!(
            contract.release == Release::Mutual
                && source.output.script_pubkey == contract.script()?.to_p2wsh()
                && tx.input.len() == 1
                && tx.input[0].previous_output == source.point
                && tx.output.len() == 3
                && tx.output[0] == pay(contract.payout, self.paid)
                && tx.output[1].script_pubkey == pay(contract.change, 0).script_pubkey,
            "wrong contract"
        );
        let in_mempool = node.check_relay(&[(&tx, contract.fee(false)?)])? == 1;
        let closed = Entry::Closed(*self);
        let saved = record.remember(&slot(self.paid), &id, || Ok(closed.clone()))?;
        ensure!(saved == closed, "a later claim exists");
        Ok(Claim {
            transaction: tx,
            in_mempool,
            blocks_before_refund,
        })
    }

    /// Give a watcher exactly one terminal transaction. No note, payment
    /// history, signing record, viewing capability or authorization to edit it.
    pub fn delegate(
        &self,
        node: &RegtestNode,
        contract: &Contract,
        source: &Coin,
        policy: Policy,
        key: &Backup,
    ) -> Result<(Ticket, Vec<u8>)> {
        let tx = self
            .collect(node, contract, source, policy, key)?
            .transaction;
        let payout = Coin::at(&tx, 0)?;
        exit::Route {
            sources: vec![source.clone()],
            refund_blocks: contract.refund_blocks,
            policy,
            steps: vec![exit::Step {
                tx,
                fee: contract.fee(false)?,
            }],
            payout,
        }
        .ticket(node)
    }
}

impl Channel {
    /// Validate the payment, persist the cosigned close, then advance.
    /// Use a fresh, encrypted payee signing record per channel. On an
    /// interrupted write, reopen the original funding and call resume().
    pub fn accept(
        mut self,
        node: &RegtestNode,
        view: &IncomingView,
        key: &Backup,
        offer: Offer,
        expected_sats: u64,
    ) -> Result<(Self, Receipt)> {
        let previous = self.paid;
        let record = key.reopen()?;
        let id = binding(&self.source);
        let name = slot(previous);
        ensure!(
            !matches!(record.recall::<Entry>(&name, &id)?, Some(Entry::Closed(_))),
            "already released the terminal claim"
        );
        let claim = self.validate_and_accept(node, view, &signer(key)?, &offer, expected_sats)?;
        let receipt = Receipt::for_claim(previous, &claim)?;
        let entry = Entry::Payment { offer, claim };
        let saved = record.remember(&name, &id, || Ok(entry.clone()))?;
        ensure!(entry == saved, "conflicting channel update");
        Ok((self, receipt))
    }

    /// Resume from fresh, verified funding. The independently retained
    /// receipt must occur on the recovered history. A durable successor can
    /// exist when the receiver closed between the save and acknowledgement.
    pub fn resume(
        mut self,
        node: &RegtestNode,
        view: &IncomingView,
        key: &Backup,
        retained: Option<Receipt>,
    ) -> Result<(Self, Option<Receipt>)> {
        ensure!(
            self.paid == 0 && self.contract.release == Release::Mutual,
            "expected fresh payment channel"
        );
        let record = key.reopen()?;
        let secret = signer(key)?;
        ensure!(
            PublicKey::from_secret_key(&Secp256k1::new(), &secret) == self.contract.payee,
            "wrong receiver"
        );
        let height = self.ready(node)?;
        let id = binding(&self.source);
        let mut last = None;
        let mut seen = retained.is_none();
        while let Some(entry) = record.recall::<Entry>(&slot(self.paid), &id)? {
            let (offer, claim) = match entry {
                Entry::Payment { offer, claim } => (offer, claim),
                Entry::Closed(receipt) => {
                    ensure!(Some(receipt) == last, "wrong closing receipt");
                    break;
                }
            };
            let receipt = Receipt::for_claim(self.paid, &claim)?;
            let amount = receipt.paid - self.paid;
            let (window, total, expected) = self.incoming(view, &offer, amount)?;
            ensure!(
                expected.compute_txid() == claim.compute_txid(),
                "inconsistent channel history"
            );
            node.check_spend(&claim, self.contract.fee(false)?)?;
            window.apply(&mut self.ledger, height)?;
            self.paid = total;
            last = Some(receipt);
            seen |= retained == last;
        }
        ensure!(seen, "missing acknowledged channel update");
        self.ready(node)?;
        Ok((self, last))
    }
}
