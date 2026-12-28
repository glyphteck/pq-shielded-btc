//! Offline review of this wallet's cooperative P2WSH templates. This is
//! narrower than a Script interpreter and says nothing about the active tip.
use super::*;
use bitcoin::{absolute::LockTime, script::Instruction, transaction::Version};

/// Cost of publishing this entire path from its funding outputs. A live
/// inspection can find already confirmed steps or a conflicting spend.
pub struct ExitReview {
    pub payout: Coin,
    pub refund_blocks: u16,
    pub transactions: usize,
    pub vbytes: usize,
    pub fee_sats: u64,
}

impl Ticket {
    /// Check the approved bytes against independent funding records in
    /// transaction order and the recipient's own script and amount. Keep
    /// the digest separately. This does not check the funding transactions,
    /// confirmations, expiry, relay policy or the private payment history.
    pub fn review(&self, bytes: &[u8], funding: &[Coin], expected: &TxOut) -> Result<ExitReview> {
        let route = self.route(bytes)?;
        ensure!(route.sources == funding, "different funding outputs");
        ensure!(&route.payout.output == expected, "different exit payment");
        Ok(ExitReview {
            payout: route.payout,
            refund_blocks: route.refund_blocks,
            transactions: route.steps.len(),
            vbytes: route.steps.iter().map(|step| step.tx.vsize()).sum(),
            fee_sats: route.steps.iter().map(|step| step.fee).sum(),
        })
    }
}

impl Step {
    pub(super) fn check(&self, sources: &[Coin], delay: Option<u16>) -> Result<()> {
        let tx = &self.tx;
        ensure!(
            tx.version == Version::TWO
                && tx.lock_time == LockTime::ZERO
                && tx.input.len() == sources.len(),
            "unexpected exit transaction"
        );
        let mut points = std::collections::HashSet::new();
        let mut available = 0u64;
        let secp = Secp256k1::verification_only();
        for (i, (input, source)) in tx.input.iter().zip(sources).enumerate() {
            ensure!(points.insert(source.point), "duplicate funding output");
            available = available
                .checked_add(source.sats())
                .context("deposit overflow")?;
            ensure!(
                available <= Amount::MAX_MONEY.to_sat(),
                "invalid deposit amount"
            );
            ensure!(
                input.script_sig.is_empty()
                    && input.sequence == Sequence::MAX
                    && (3..=18).contains(&input.witness.len()),
                "unexpected exit input"
            );

            // Read only the proposed keys from the witness. Rebuilding the
            // exact script binds every opcode, the refund delay and the order
            // of the keys to the output being spent.
            let mut stack: Vec<_> = input.witness.iter().collect();
            let script = bitcoin::Script::from_bytes(stack.pop().context("missing exit script")?);
            let mut keys = Vec::new();
            for instruction in script.instructions_minimal() {
                if let Instruction::PushBytes(data) = instruction?
                    && data.len() == 33
                {
                    ensure!(keys.len() < 17, "too many exit keys");
                    keys.push(PublicKey::from_slice(data.as_bytes())?);
                }
            }
            let refund = if let Some(blocks) = delay {
                ensure!(
                    blocks != 0 && stack.pop() == Some(&[1][..]),
                    "expected cooperative close"
                );
                Some((
                    keys.pop().context("missing refund key")?,
                    blocks,
                    Release::Mutual,
                ))
            } else {
                None
            };
            ensure!(
                (2..=16).contains(&keys.len())
                    && keys.len() == stack.len()
                    && cooperative_script(&keys, refund).as_script() == script,
                "wrong cooperative exit script"
            );
            let msg = input_message(tx, i, script, source)?;
            for (key, sig) in keys.iter().zip(stack.into_iter().rev()) {
                verify_signature(&secp, &msg, key, sig)?;
            }
        }
        let left = tx
            .output
            .iter()
            .try_fold(available, |s, o| s.checked_sub(o.value.to_sat()));
        ensure!(left == Some(self.fee), "wrong split fee");
        Ok(())
    }
}
