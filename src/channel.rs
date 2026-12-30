//! A separate bilateral settlement experiment for disconnected regtest.
//!
//! The payer locks the full capacity in a SegWit channel before the first
//! payment. Each private payment carries a new cumulative SIGHASH_ALL offer.
//! The recipient can close without the payer once it holds a complete claim.
//! There is no separate pool payout. This script uses classical ECDSA.
//! Publish and confirm before the refund deadline. A reorg, congestion or
//! prolonged absence can still defeat collection. Keep old claims private.

mod exit;
pub use exit::{Exit, ExitDeadline, ExitPlan, ExitReview, Ticket};
pub mod fanout;
mod refund;
pub use refund::{RefundStatus, RefundTicket};
mod outgoing;
pub use outgoing::{Order, Sent};
mod receipt;
pub use receipt::{Claim, Receipt};
mod offline;
pub(crate) use offline::demo::Task;
pub use offline::demo::{OfflineBudget, create_offline, quote_offline, replay_offline};
pub use offline::{InvoiceFunding, InvoiceOrder, OfflineInvoice, OfflineReceipt, serve_invoice};
mod recording;
pub use recording::ChannelCosts;
mod swap;
pub use swap::{Counterpayment, ExchangeReceipt, ExchangeStatus, HeldPayment};

/// A specific transaction output and its height in the selected chain.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Lock {
    pub coin: Coin,
    pub height: u32,
}

use crate::{
    PaymentWindow,
    ledger::{DepositBody, Ledger, hash_domain},
    pqsb::{RATE, pay},
    wallet::{Delivery, IncomingView, Wallet},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, EcdsaSighashType, ScriptBuf, Sequence, Transaction, TxOut, Witness,
    ecdsa::Signature,
    hashes::Hash as _,
    opcodes::all::{OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CSV, OP_DROP, OP_ELSE, OP_ENDIF, OP_IF},
    script::Builder,
    secp256k1::{Message, PublicKey, Secp256k1, SecretKey},
    sighash::SighashCache,
};
use glyphteck_regtest::{Coin, RegtestNode, spending};

/// A confirmed payout or refund, as seen by one node. The depth always
/// belongs to the output's creating transaction. A later spend can leave
/// the active chain and still be pending on that node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputState {
    Available {
        confirmations: u32,
    },
    PendingSpend {
        confirmations: u32,
        by: bitcoin::Txid,
    },
    Spent(bitcoin::Txid),
}

impl OutputState {
    /// No confirmed output on this branch means there is no state to report.
    fn read(node: &RegtestNode, coin: &Coin) -> Result<Option<Self>> {
        use crate::joint::Policy as _;
        node.with_pending(node.chain_tip()?, &[coin.point], |pending| {
            Self::observe(node, coin, pending)
        })
    }

    fn observe(
        node: &RegtestNode,
        coin: &Coin,
        pending: &glyphteck_regtest::mempool::Spends,
    ) -> Result<Option<Self>> {
        use glyphteck_regtest::CoinHistory;
        let spender = pending.spender(coin.point);
        Ok(match node.coin_history(coin)? {
            CoinHistory::Missing => None,
            CoinHistory::Spent(tx) => {
                ensure!(spender.is_none(), "confirmed spend also pending");
                Some(Self::Spent(tx.compute_txid()))
            }
            CoinHistory::Unspent(confirmations) => Some(match spender {
                Some(tx) => Self::PendingSpend {
                    confirmations,
                    by: tx.compute_txid(),
                },
                None => Self::Available { confirmations },
            }),
        })
    }
}

/// Choose before either party funds. A hash condition is never optional
/// at redemption once it appears in a funding output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Release {
    Mutual,
    Preimage([u8; 32]),
}

/// Public terms. Agree fresh keys and authenticated P2WSH destinations
/// before funding. Only the payment and refund keys control the channel.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Contract {
    pub payer: PublicKey,
    pub payee: PublicKey,
    pub payout: [u8; 32],
    pub change: [u8; 32],
    pub refund_blocks: u16,
    pub release: Release,
}

/// One PQSB input funds multiple independent payment channels. The payer
/// chooses the output order before signing and needs a fresh key per role.
/// Every lock is visible. No recipient can block another's close or refund.
pub fn funding(input: &Coin, channels: &[(Contract, u64)], change: [u8; 32]) -> Result<Vec<TxOut>> {
    use std::collections::HashSet;
    ensure!(!channels.is_empty(), "missing channels");
    let mut keys = HashSet::new();
    let mut destinations = HashSet::from([change, crate::pqsb::destination(&input.output)?]);
    ensure!(destinations.len() == 2, "reused funding destination");
    let mut fixed = Vec::new();
    for &(terms, amount) in channels {
        ensure!(
            keys.insert(terms.payer)
                && keys.insert(terms.payee)
                && destinations.insert(terms.payout)
                && destinations.insert(terms.change),
            "reused channel key or destination"
        );
        let output = terms.funding(amount)?;
        ensure!(
            destinations.insert(crate::pqsb::destination(&output)?),
            "reused channel lock"
        );
        fixed.push(output);
    }
    let outputs = crate::settlement::funded(input.sats(), fixed, change, None)?;
    ensure!(
        crate::pqsb::fee(&outputs) <= RATE * 100_000,
        "funding exceeds standard weight"
    );
    Ok(outputs)
}

/// The two parties agree these local acceptance margins in advance.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Policy {
    pub confirmations: u16,
    pub claim_blocks: u16,
}

impl Policy {
    fn ready(&self, node: &RegtestNode, source: &Coin, at: u32, deadline: u32) -> Result<u32> {
        ensure!(
            self.claim_blocks > 0 && self.confirmations > 0,
            "missing confirmation margin"
        );
        let tip = self.confirmed(node, source, at)?;
        ensure!(
            tip.checked_add(u32::from(self.claim_blocks))
                .is_some_and(|end| end < deadline),
            "insufficient time to confirm claim"
        );
        Ok(tip)
    }

    fn confirmed(&self, node: &RegtestNode, source: &Coin, at: u32) -> Result<u32> {
        let tip = node.height()?;
        ensure!(
            self.confirmations > 0
                && at != 0
                && tip >= at
                && tip - at + 1 >= u32::from(self.confirmations),
            "funding not confirmed"
        );
        let block = node.block(at)?;
        ensure!(
            block
                .txdata
                .iter()
                .skip(1)
                .any(|tx| tx.compute_txid() == source.point.txid
                    && tx.output.get(source.point.vout as usize) == Some(&source.output))
                && node.unspent(source)?,
            "funding missing or spent"
        );
        Ok(tip)
    }

    /// The acceptance margin protects a new buyer. Holders with a
    /// pre-existing claim can still attempt a close in the final blocks.
    /// A reorg can move the same output to a different height. A signed
    /// claim follows its outpoint. Only use its current confirmed depth.
    pub(crate) fn closing(
        &self,
        node: &RegtestNode,
        source: &Coin,
        refund_blocks: u16,
    ) -> Result<u32> {
        let depth = node
            .unspent_depth(source)?
            .context("funding missing or spent")?;
        self.blocks_before_refund(depth, refund_blocks)
    }

    fn blocks_before_refund(&self, depth: u32, refund_blocks: u16) -> Result<u32> {
        ensure!(
            self.confirmations > 0 && depth >= u32::from(self.confirmations),
            "funding not confirmed"
        );
        let wait = u32::from(refund_blocks);
        ensure!(depth < wait, "refund race");
        Ok(wait - depth)
    }
}

fn message(tx: &Transaction, script: &bitcoin::Script, source: &Coin) -> Result<Message> {
    ensure!(tx.input.len() == 1, "expected one contract input");
    input_message(tx, 0, script, source)
}

/// Every approval binds the complete set and order of outpoints, this
/// input's script and amount, and every output (BIP 143 SIGHASH_ALL).
fn input_message(
    tx: &Transaction,
    index: usize,
    script: &bitcoin::Script,
    source: &Coin,
) -> Result<Message> {
    ensure!(
        tx.input
            .get(index)
            .is_some_and(|input| input.previous_output == source.point)
            && script.to_p2wsh() == source.output.script_pubkey,
        "wrong contract input"
    );
    let digest = SighashCache::new(tx).p2wsh_signature_hash(
        index,
        script,
        source.output.value,
        EcdsaSighashType::All,
    )?;
    Ok(Message::from_digest(digest.to_byte_array()))
}

pub struct Channel {
    contract: Contract,
    policy: Policy,
    source: Coin,
    funded_at: u32,
    script: ScriptBuf,
    ledger: Ledger,
    paid: u64,
}

/// Deliver privately to the recipient. Revealing the complete claim to
/// the payer would let the payer close the channel at an earlier balance.
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub payment: Vec<u8>,
    pub signature: Vec<u8>,
}

// Use the same contract template for construction and offline review.
fn cooperative_script(keys: &[PublicKey], refund: Option<(PublicKey, u16, Release)>) -> ScriptBuf {
    let mut script = Builder::new();
    if let Some((_, _, release)) = refund {
        script = script.push_opcode(OP_IF);
        if let Release::Preimage(hash) = release {
            script = swap::condition(script, hash);
        }
    }
    for (i, key) in keys.iter().enumerate() {
        let op = if i + 1 == keys.len() {
            OP_CHECKSIG
        } else {
            OP_CHECKSIGVERIFY
        };
        script = script.push_slice(key.serialize()).push_opcode(op);
    }
    if let Some((key, delay, _)) = refund {
        script = script
            .push_opcode(OP_ELSE)
            .push_int(i64::from(delay))
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_slice(key.serialize())
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_ENDIF);
    }
    script.into_script()
}

fn verify_signature(
    secp: &Secp256k1<impl bitcoin::secp256k1::Verification>,
    message: &Message,
    key: &PublicKey,
    bytes: &[u8],
) -> Result<()> {
    let sig = Signature::from_slice(bytes)?;
    ensure!(
        sig.sighash_type == EcdsaSighashType::All && sig.to_vec() == bytes && bytes.len() <= 73,
        "incomplete signature"
    );
    secp.verify_ecdsa(message, &sig.signature, key)?;
    Ok(())
}

impl Contract {
    fn script(&self) -> Result<ScriptBuf> {
        ensure!(
            self.payer != self.payee && self.payout != self.change,
            "shared channel keys"
        );
        ensure!(self.refund_blocks > 0, "missing channel lifetime");
        Ok(cooperative_script(
            &[self.payer, self.payee],
            Some((self.payer, self.refund_blocks, self.release)),
        ))
    }

    /// The cooperative close has two P2WSH payouts and a private-state
    /// commitment. Price maximal standard signature lengths before funding.
    fn fee(&self, refund: bool) -> Result<u64> {
        let script = self.script()?;
        if refund {
            return Ok(refund::fee(&script));
        }
        let mut template = spending(bitcoin::OutPoint::null(), vec![pay(self.change, 0)]);
        template.output.push(pay(self.payout, 0));
        template.output.push(crate::settlement::data(vec![0; 32])?);
        let sig = [0; 73];
        let mut items = vec![&sig[..], &sig[..]];
        if matches!(self.release, Release::Preimage(_)) {
            items.push(&[0; 32]);
        }
        items.extend([&[1][..], script.as_bytes()]);
        template.input[0].witness = Witness::from_slice(&items);
        Ok(RATE * template.vsize() as u64)
    }

    /// Lock the quoted close fee in addition to principal. Two non-dust
    /// outputs must fit even on the last update.
    pub fn funding(&self, principal: u64) -> Result<TxOut> {
        let dust = pay(self.change, 0)
            .script_pubkey
            .minimal_non_dust()
            .to_sat();
        let value = principal
            .checked_add(self.fee(false)?)
            .context("capacity overflow")?;
        ensure!(
            principal >= 2 * dust && value <= Amount::MAX_MONEY.to_sat(),
            "invalid channel capacity"
        );
        Ok(TxOut {
            value: Amount::from_sat(value),
            script_pubkey: self.script()?.to_p2wsh(),
        })
    }

    fn return_path(&self) -> Result<refund::Terms> {
        Ok(refund::Terms {
            script: self.script()?,
            key: self.payer,
            delay: self.refund_blocks,
            destination: self.change,
        })
    }

    /// Prepare against the exact funding output before releasing the parent.
    /// No confirmed lock, note or cooperation by the payee is needed.
    pub fn refund(&self, source: &Coin, key: &SecretKey) -> Result<Transaction> {
        self.return_path()?.sign(source, key)
    }

    pub fn retain_refund(
        &self,
        backup: &glyphteck_delivery::recovery::Backup,
        source: &Coin,
        tx: &Transaction,
    ) -> Result<(RefundTicket, Vec<u8>)> {
        self.return_path()?.retain(backup, source, tx)
    }

    /// Open against a real confirmed contract, never a synthetic credit.
    /// Neither party should use this source for joint settlement too.
    pub fn open(
        &self,
        node: &RegtestNode,
        policy: Policy,
        at: u32,
        source: Coin,
        credit: DepositBody,
    ) -> Result<Channel> {
        ensure!(
            source.output == self.funding(credit.sats)?,
            "wrong channel funding"
        );
        let ledger = Ledger::open(source.point, credit, crate::verifier_schedule()?)?;
        let channel = Channel {
            contract: *self,
            policy,
            source,
            funded_at: at,
            ledger,
            paid: 0,
            script: self.script()?,
        };
        channel.ready(node)?;
        Ok(channel)
    }
}

impl Channel {
    pub fn paid_sats(&self) -> u64 {
        self.paid
    }

    pub fn first_refund_height(&self) -> Result<u32> {
        self.funded_at
            .checked_add(u32::from(self.contract.refund_blocks))
            .context("height overflow")
    }

    fn ready(&self, node: &RegtestNode) -> Result<u32> {
        self.policy.ready(
            node,
            &self.source,
            self.funded_at,
            self.first_refund_height()?,
        )
    }

    fn claim(&self, cumulative: u64, payment: &[u8]) -> Result<Transaction> {
        let unpaid = self
            .ledger
            .balance()
            .checked_sub(cumulative)
            .context("channel capacity exceeded")?;
        let paid = pay(self.contract.payout, cumulative);
        let change = pay(self.contract.change, unpaid);
        ensure!(
            [&paid, &change]
                .iter()
                .all(|o| o.value >= o.script_pubkey.minimal_non_dust()),
            "dust channel payout"
        );
        let id = hash_domain(b"channel-close", &[&self.ledger.pool(), payment]);
        Ok(spending(
            self.source.point,
            vec![paid, change, crate::settlement::data(id.to_vec())?],
        ))
    }

    fn sign(&self, tx: &Transaction, who: PublicKey, key: &SecretKey) -> Result<Signature> {
        let secp = Secp256k1::new();
        ensure!(
            PublicKey::from_secret_key(&secp, key) == who,
            "wrong channel signer"
        );
        Ok(Signature::sighash_all(secp.sign_ecdsa(
            &message(tx, &self.script, &self.source)?,
            key,
        )))
    }

    /// Create an incremental private payment and authorize only the exact
    /// cumulative close. The seller alone retains the cosigned transaction.
    fn offer(
        &self,
        node: &RegtestNode,
        payer: &Wallet,
        key: &SecretKey,
        to: Delivery<'_>,
        sats: u64,
    ) -> Result<Offer> {
        self.ready(node)?;
        ensure!(
            self.contract.release == Release::Mutual || self.paid == 0,
            "one exchange per lock"
        );
        let total = self.paid.checked_add(sats).context("payment overflow")?;
        let payment =
            PaymentWindow::new(vec![payer.pay(&self.ledger, &[(to, sats)])?])?.encode()?;
        let draft = self.claim(total, &payment)?;
        Ok(Offer {
            payment,
            signature: self.sign(&draft, self.contract.payer, key)?.to_vec(),
        })
    }

    fn checked(
        &self,
        offer: &Offer,
        expected_sats: u64,
    ) -> Result<(PaymentWindow, u64, Transaction)> {
        ensure!(
            self.contract.release == Release::Mutual || self.paid == 0,
            "one exchange per lock"
        );
        let window = PaymentWindow::decode(&offer.payment)?;
        ensure!(
            expected_sats > 0 && window.len() == 1,
            "expected one payment"
        );
        let total = self
            .paid
            .checked_add(expected_sats)
            .context("payment overflow")?;
        let tx = self.claim(total, &offer.payment)?;
        verify_signature(
            &Secp256k1::verification_only(),
            &message(&tx, &self.script, &self.source)?,
            &self.contract.payer,
            &offer.signature,
        )?;
        Ok((window, total, tx))
    }

    /// Apply a saved outgoing offer to the payer's independent copy before
    /// delivery. A retry sends those exact bytes. The payer never receives a
    /// complete close and cannot publish an obsolete balance on its own.
    fn record_outgoing(&mut self, node: &RegtestNode, offer: &Offer, sats: u64) -> Result<()> {
        let height = self.ready(node)?;
        let (window, total, _) = self.checked(offer, sats)?;
        window.apply(&mut self.ledger, height)?;
        self.paid = total;
        Ok(())
    }

    /// Only called on an uncommitted receiver state, including restart.
    fn validate_and_accept(
        &mut self,
        node: &RegtestNode,
        view: &IncomingView,
        key: &SecretKey,
        offer: &Offer,
        expected_sats: u64,
    ) -> Result<Transaction> {
        ensure!(
            self.contract.release == Release::Mutual,
            "conditional payment needs both locked legs"
        );
        let height = self.ready(node)?;
        let (window, total, tx) = self.cosign(view, key, offer, expected_sats)?;
        node.check_spend(&tx, self.contract.fee(false)?)?;
        window.apply(&mut self.ledger, height)?;
        self.paid = total;
        Ok(tx)
    }

    fn incoming(
        &self,
        view: &IncomingView,
        offer: &Offer,
        expected_sats: u64,
    ) -> Result<(PaymentWindow, u64, Transaction)> {
        let (window, total, tx) = self.checked(offer, expected_sats)?;
        let mut received = Vec::new();
        for spend in window.spends() {
            for note in spend.deliveries()? {
                if let Some(opening) = view.open(&note) {
                    received.push(opening.value);
                }
            }
        }
        ensure!(received == [expected_sats], "channel invoice mismatch");
        Ok((window, total, tx))
    }

    fn cosign(
        &self,
        view: &IncomingView,
        key: &SecretKey,
        offer: &Offer,
        expected_sats: u64,
    ) -> Result<(PaymentWindow, u64, Transaction)> {
        let (window, total, mut tx) = self.incoming(view, offer, expected_sats)?;
        let sig = self.sign(&tx, self.contract.payee, key)?;
        tx.input[0].witness = Witness::from_slice(&[
            sig.to_vec().as_slice(),
            offer.signature.as_slice(),
            &[1],
            self.script.as_bytes(),
        ]);
        Ok((window, total, tx))
    }
}

#[cfg(test)]
#[path = "../tests/rounds/channel.rs"]
mod tests;
