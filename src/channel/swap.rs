//! One conditional private payment against a separate Bitcoin HTLC.
//! The long leg locks first. It can only be collected with the same
//! preimage that opens the later, shorter lock. The on-chain hash links
//! both redemptions. This moves the condition into the exit scripts and
//! leaves the private proof statement unchanged. No transferable swap note.

use super::*;
use bitcoin::{
    hashes::sha256,
    opcodes::all::{OP_EQUALVERIFY, OP_SHA256, OP_SIZE},
};
use glyphteck_delivery::{
    local::{decode, encode},
    recovery::{Backup, SigningState},
};
use serde::{Deserialize, Serialize};

pub(super) fn condition(builder: Builder, hash: [u8; 32]) -> Builder {
    builder
        .push_opcode(OP_SIZE)
        .push_int(32)
        .push_opcode(OP_EQUALVERIFY)
        .push_opcode(OP_SHA256)
        .push_slice(hash)
        .push_opcode(OP_EQUALVERIFY)
}

/// The buyer of the private payment locks bitcoin to the party who
/// generated the preimage. Use fresh, independently authenticated keys.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counterpayment {
    pub hash: [u8; 32],
    pub redeemer: PublicKey,
    pub refunder: PublicKey,
    pub sats: u64,
    pub refund_blocks: u16,
}

/// A cosigned conditional close. The private receiver keeps this pending
/// until the other leg discloses the preimage. It has no unconditional value.
pub struct HeldPayment {
    first: Channel,
    claim: Transaction,
    counter: Counterpayment,
}

const HOLD: &[u8] = b"glyphteck/conditional-close/v1";

/// A private receipt kept independently of the payee's encrypted journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeReceipt(pub [u8; 32]);

/// Both outpoints and the cosigned close. Recovery requires neither the
/// sender's wallet nor the original proof or note openings.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
struct Exchange {
    contract: Contract,
    source: Coin,
    policy: Policy,
    claim: Transaction,
    counter: Counterpayment,
    short: Coin,
}

impl Exchange {
    fn receipt(&self) -> Result<ExchangeReceipt> {
        Ok(ExchangeReceipt(hash_domain(HOLD, &[&encode(self)?])))
    }
}

impl Counterpayment {
    fn script(&self) -> Result<ScriptBuf> {
        ensure!(
            self.redeemer != self.refunder && self.refund_blocks > 0,
            "invalid counterpayment"
        );
        Ok(condition(Builder::new().push_opcode(OP_IF), self.hash)
            .push_slice(self.redeemer.serialize())
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_ELSE)
            .push_int(i64::from(self.refund_blocks))
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_slice(self.refunder.serialize())
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_ENDIF)
            .into_script())
    }

    fn fee(&self, refund: bool) -> Result<u64> {
        let script = self.script()?;
        if refund {
            return Ok(refund::fee(&script));
        }
        let mut tx = spending(bitcoin::OutPoint::null(), vec![pay([0; 32], 0)]);
        tx.input[0].witness =
            Witness::from_slice(&[&[0; 73][..], &[0; 32], &[1], script.as_bytes()]);
        Ok(RATE * tx.vsize() as u64)
    }

    fn output(&self) -> Result<TxOut> {
        let amount = self
            .sats
            .checked_add(self.fee(false)?)
            .context("amount overflow")?;
        ensure!(
            amount <= Amount::MAX_MONEY.to_sat()
                && self.sats >= pay([0; 32], 0).script_pubkey.minimal_non_dust().to_sat(),
            "invalid exchange amount"
        );
        Ok(TxOut {
            value: Amount::from_sat(amount),
            script_pubkey: self.script()?.to_p2wsh(),
        })
    }

    fn deadlines(&self, first: &Channel, at: u32) -> Result<u32> {
        ensure!(
            first.contract.release == Release::Preimage(self.hash),
            "different payment hash"
        );
        ensure!(
            at > first.funded_at && first.policy.confirmations <= self.refund_blocks,
            "bad funding order"
        );
        let margin = u32::from(first.policy.claim_blocks);
        let end = at
            .checked_add(u32::from(self.refund_blocks))
            .context("timeout overflow")?;
        ensure!(
            u32::from(self.refund_blocks) >= u32::from(first.policy.confirmations) + margin,
            "short redemption window"
        );
        ensure!(
            end.checked_add(margin).context("margin overflow")? < first.first_refund_height()?,
            "unsafe refund order"
        );
        for key in [self.redeemer, self.refunder] {
            ensure!(
                key != first.contract.payer && key != first.contract.payee,
                "reused contract key"
            );
        }
        Ok(end)
    }

    fn confirmed(&self, node: &RegtestNode, lock: &Lock) -> Result<()> {
        ensure!(
            lock.coin.output == self.output()?,
            "counterpayment terms changed"
        );
        let block = node.block(lock.height)?;
        ensure!(
            block
                .txdata
                .iter()
                .skip(1)
                .any(|t| t.compute_txid() == lock.coin.point.txid
                    && t.output.get(lock.coin.point.vout as usize) == Some(&lock.coin.output)),
            "missing counterpayment"
        );
        Ok(())
    }

    /// Only disclose the secret after verifying both locks, confirmation
    /// depths, remaining time and the specific destination and amount.
    pub fn redeem(
        &self,
        node: &RegtestNode,
        first: &Channel,
        lock: &Lock,
        key: &Backup,
        destination: [u8; 32],
        preimage: &[u8; 32],
    ) -> Result<Transaction> {
        let checkpoint = node.tip()?;
        let tip = first.ready(node)?;
        ensure!(tip == checkpoint.0, "funding changed before redemption");
        ensure!(first.paid_sats() > 0, "missing signed offer");
        let end = self.deadlines(first, lock.height)?;
        self.confirmed(node, lock)?;
        ensure!(
            tip >= lock.height
                && tip - lock.height + 1 >= u32::from(first.policy.confirmations)
                && node.unspent(&lock.coin)?,
            "short leg not confirmed"
        );
        ensure!(
            tip.checked_add(u32::from(first.policy.claim_blocks))
                .is_some_and(|h| h < end),
            "too late to reveal"
        );
        ensure!(
            sha256::Hash::hash(preimage).to_byte_array() == self.hash,
            "wrong exchange preimage"
        );
        let secp = Secp256k1::new();
        let signing_key = receipt::signer(key)?;
        ensure!(
            PublicKey::from_secret_key(&secp, &signing_key) == self.redeemer,
            "wrong exchange signer"
        );
        let journal = key.reopen()?;
        let pending = node.pending_spends(&[first.source.point, lock.coin.point])?;
        ensure!(
            pending.spender(first.source.point).is_none(),
            "long leg already claimed"
        );
        if let Some(existing) = pending.spender(lock.coin.point) {
            let SigningState::Signed(raw) = journal.signing_state()? else {
                anyhow::bail!("counterpayment already claimed");
            };
            ensure!(
                decode::<Transaction>(&raw)? == *existing,
                "competing counterpayment spend"
            );
        }
        // No heights in the decision. A reorganization moves outpoints
        // through time, but must never redirect either side of this swap.
        let request = encode(&(
            b"glyphteck/conditional-redeem/v1",
            &first.source,
            first.contract,
            first.policy,
            first.paid_sats(),
            self,
            &lock.coin,
            destination,
        ))?;
        let bytes = journal.decide(&request, |_| {
            let mut tx = spending(lock.coin.point, vec![pay(destination, self.sats)]);
            let script = self.script()?;
            let sig = Signature::sighash_all(
                secp.sign_ecdsa(&message(&tx, &script, &lock.coin)?, &signing_key),
            )
            .to_vec();
            tx.input[0].witness =
                Witness::from_slice(&[sig.as_slice(), preimage, &[1], script.as_bytes()]);
            encode(&tx)
        })?;
        let tx: Transaction = decode(&bytes)?;
        node.check_relay(&[(&tx, self.fee(false)?)])?;
        ensure!(
            node.tip()? == checkpoint
                && node.pending_spends(&[first.source.point, lock.coin.point])? == pending,
            "exchange changed before disclosure"
        );
        Ok(tx)
    }

    fn return_path(&self, coin: &Coin, destination: [u8; 32]) -> Result<refund::Terms> {
        ensure!(coin.output == self.output()?, "unexpected exchange output");
        Ok(refund::Terms {
            script: self.script()?,
            key: self.refunder,
            delay: self.refund_blocks,
            destination,
        })
    }

    /// Sign locally. Bitcoin enforces the relative expiry.
    pub fn refund(
        &self,
        source: &Coin,
        key: &SecretKey,
        destination: [u8; 32],
    ) -> Result<Transaction> {
        self.return_path(source, destination)?.sign(source, key)
    }

    pub fn retain_refund(
        &self,
        backup: &Backup,
        source: &Coin,
        destination: [u8; 32],
        tx: &Transaction,
    ) -> Result<(RefundTicket, Vec<u8>)> {
        self.return_path(source, destination)?
            .retain(backup, source, tx)
    }
}

impl Channel {
    /// Consume a one-use conditional channel. Check the invoice, signature
    /// and private proof before committing counterparty capital.
    pub fn hold(
        mut self,
        node: &RegtestNode,
        view: &IncomingView,
        key: &SecretKey,
        offer: &Offer,
        invoice_sats: u64,
        counter: Counterpayment,
    ) -> Result<HeldPayment> {
        let height = self.ready(node)?;
        counter.deadlines(&self, height.checked_add(1).context("height overflow")?)?;
        counter.output()?;
        let (window, _, claim) = self.cosign(view, key, offer, invoice_sats)?;
        window.apply(&mut self.ledger, height)?;
        Ok(HeldPayment {
            first: self,
            claim,
            counter,
        })
    }
}

impl HeldPayment {
    /// Use the output in a fresh, independent Bitcoin transaction. Check the
    /// actual mined height again before revealing the secret.
    pub fn funding(&self, node: &RegtestNode) -> Result<TxOut> {
        let height = self.first.ready(node)?;
        self.counter.deadlines(
            &self.first,
            height.checked_add(1).context("height overflow")?,
        )?;
        self.counter.output()
    }

    /// Save the cosigned long claim and the exact short output before
    /// releasing the counterpayment. A fresh key protects each swap.
    pub fn retain(
        &self,
        node: &RegtestNode,
        key: &Backup,
        short: &Coin,
    ) -> Result<ExchangeReceipt> {
        ensure!(
            short.output == self.funding(node)?
                && !short.point.is_null()
                && short.point != self.first.source.point,
            "wrong counterpayment"
        );
        ensure!(
            PublicKey::from_secret_key(&Secp256k1::new(), &receipt::signer(key)?)
                == self.first.contract.payee,
            "wrong recipient"
        );
        let exchange = Exchange {
            contract: self.first.contract,
            source: self.first.source.clone(),
            policy: self.first.policy,
            claim: self.claim.clone(),
            counter: self.counter,
            short: short.clone(),
        };
        let receipt = exchange.receipt()?;
        let saved = key
            .reopen()?
            .remember("held-exchange", HOLD, || Ok(exchange))?;
        ensure!(
            saved.receipt()? == receipt,
            "different exchange already approved"
        );
        Ok(receipt)
    }
}

/// The short refund reveals no preimage. Waiting covers a missing funding
/// transaction and any redemption still in the mempool.
pub enum ExchangeStatus {
    Waiting {
        blocks_before_refund: u32,
    },
    Returned,
    Claimable(Claim),
    /// The approved payout is confirmed, whether or not it has moved since.
    Collected {
        payout: Coin,
        state: OutputState,
    },
}

impl ExchangeReceipt {
    /// Export before releasing the short funding transaction. A watcher
    /// learns both locks, their amounts and the close. It cannot redirect
    /// the payment and gets no note data, secret or signing key.
    pub fn delegate(&self, key: &Backup) -> Result<Vec<u8>> {
        let held: Exchange = key
            .reopen()?
            .recall("held-exchange", HOLD)?
            .context("missing exchange record")?;
        ensure!(held.receipt()? == *self, "wrong exchange receipt");
        encode(&held)
    }

    /// Read both legs again on every attempt. Never take a block number
    /// or a secret from the counterparty. A reorg can restore the locks.
    pub fn inspect(&self, node: &RegtestNode, bytes: &[u8]) -> Result<ExchangeStatus> {
        ensure!(
            bytes.len() <= 16 * 1024 && hash_domain(HOLD, &[bytes]) == self.0,
            "wrong conditional close"
        );
        let tip = node.tip()?;
        let held: Exchange = decode(bytes)?;
        let status = held.inspect(node)?;
        ensure!(node.tip()? == tip, "exchange branch changed");
        Ok(status)
    }
}

impl Exchange {
    fn inspect(self, node: &RegtestNode) -> Result<ExchangeStatus> {
        let payout = Coin::at(&self.claim, 0)?;
        if let Some(state) = OutputState::read(node, &payout)? {
            return Ok(ExchangeStatus::Collected { payout, state });
        }
        let remaining = || {
            self.policy
                .closing(node, &self.source, self.contract.refund_blocks)
        };
        let Some(spend) = node.confirmed_spend(&self.short)? else {
            return Ok(ExchangeStatus::Waiting {
                blocks_before_refund: remaining()?,
            });
        };
        let witness = spend
            .input
            .into_iter()
            .find(|i| i.previous_output == self.short.point)
            .context("missing counterpayment input")?
            .witness;
        let script = self.counter.script()?;
        if witness.len() == 3 && witness[1].is_empty() && witness[2] == *script.as_bytes() {
            return Ok(ExchangeStatus::Returned);
        }
        ensure!(
            witness.len() == 4 && witness[2] == [1] && witness[3] == *script.as_bytes(),
            "no exchange disclosure"
        );
        let secret: &[u8; 32] = witness[1].try_into()?;
        ensure!(
            sha256::Hash::hash(secret).to_byte_array() == self.counter.hash,
            "unmatched payment hash"
        );
        let blocks_before_refund = remaining()?;
        let mut tx = self.claim;
        ensure!(
            tx.input.len() == 1 && tx.input[0].previous_output == self.source.point,
            "wrong conditional input"
        );
        let signatures = &tx.input[0].witness;
        ensure!(signatures.len() == 4, "incomplete conditional close");
        tx.input[0].witness = Witness::from_slice(&[
            &signatures[0],
            &signatures[1],
            secret,
            &[1],
            self.contract.script()?.as_bytes(),
        ]);
        let in_mempool = node.check_relay(&[(&tx, self.contract.fee(false)?)])? == 1;
        Ok(ExchangeStatus::Claimable(Claim {
            transaction: tx,
            in_mempool,
            blocks_before_refund,
        }))
    }
}

#[cfg(test)]
#[path = "../../tests/rounds/swap.rs"]
mod tests;
