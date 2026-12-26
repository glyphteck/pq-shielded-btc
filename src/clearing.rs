//! A finite round of private payments followed by one atomic bitcoin settlement.
//! No partial group, proposed withdrawal or published proof grants bitcoin credit.
use crate::{
    chain::AGG_WIDTH,
    ledger::{Envelope, Ledger, Payout, SpendBody},
    plan::Terms,
    settlement::{Partitions, Row, bind},
};
use anyhow::{Context, Result, bail, ensure};
use glyphteck_regtest::Coin;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Settlement {
    /// The one transaction which commits all the withdrawals.
    pub height: u32,
    /// Private payments inside the round. No individual value or destination.
    pub transfers: usize,
    /// Published transcript including length fields and fixed padding.
    pub transcript_bytes: usize,
    pub envelope_bytes: usize,
    pub proof_bytes: usize,
    /// All proof carriers and the final settlement, excluding funding and collection.
    pub vbytes: usize,
    pub miner_sats: u64,
    pub publisher_sats: u64,
    /// Public withdrawal coins in bitcoin output order.
    pub payouts: Vec<Coin>,
}

/// Public envelopes. All payments are fixed before the first exit proof.
/// Withdrawals all spend against the same last root.
pub(crate) struct Transcript {
    pub batches: Vec<Envelope>,
    pub claims: Vec<Envelope>,
}

impl Transcript {
    fn envelopes(&self) -> impl Iterator<Item = &Envelope> {
        self.batches.iter().chain(&self.claims)
    }

    pub fn size(&self) -> Result<(usize, usize)> {
        let mut bytes = 0;
        let mut proofs = 0;
        for env in self.envelopes() {
            bytes += env.encode()?.len();
            proofs += match env {
                Envelope::SingleSpend { proof, .. } | Envelope::AggBatch { proof, .. } => {
                    proof.len()
                }
                Envelope::Deposit(_) => bail!("unexpected deposit in payment round"),
            };
        }
        Ok((bytes, proofs))
    }

    pub fn transfers(&self) -> Result<usize> {
        self.batches
            .iter()
            .try_fold(0, |sum, env| Ok(sum + payments(env)?.len()))
    }

    pub fn pack(&self, terms: Terms) -> Result<Partitions> {
        ensure!(!self.batches.is_empty(), "missing payments");
        ensure!(
            self.claims.len() == terms.exits,
            "incomplete withdrawal set"
        );
        let mut bytes = Vec::with_capacity(terms.capacity());
        for item in self.envelopes() {
            let raw = item.encode()?;
            ensure!(
                bytes.len() + 4 + raw.len() <= terms.capacity(),
                "publication exceeds the quote"
            );
            bytes.extend(u32::try_from(raw.len())?.to_le_bytes());
            bytes.extend(raw);
        }
        bytes.resize(terms.capacity(), 0);
        Partitions::new(terms, bytes)
    }

    pub fn read(parts: &Partitions) -> Result<Self> {
        let mut bytes = parts.bytes();
        let mut batches = Vec::new();
        while let Some((length, rest)) = bytes.split_first_chunk::<4>() {
            let n = u32::from_le_bytes(*length) as usize;
            if n == 0 {
                break;
            }
            let (raw, rest) = rest.split_at_checked(n).context("incomplete envelope")?;
            let env = Envelope::decode(raw)?;
            ensure!(env.encode()? == raw, "non-canonical envelope");
            batches.push(env);
            bytes = rest;
        }
        ensure!(
            batches.len() > parts.terms.exits,
            "incomplete payment transcript"
        );
        let claims = batches.split_off(batches.len() - parts.terms.exits);
        ensure!(
            bytes.iter().all(|&b| b == 0),
            "unexpected data after withdrawals"
        );
        Ok(Self { batches, claims })
    }

    /// Validate the complete transcript before deriving the authorized bitcoin outputs.
    pub fn apply(&self, terms: Terms, ledger: &mut Ledger, rows: &[Row]) -> Result<Vec<Payout>> {
        ensure!(!self.batches.is_empty(), "missing payments");
        bind(terms, ledger, rows)?;
        for batch in &self.batches {
            apply_batch(ledger, terms.settled(), batch)?;
        }
        let payees = self.claims.iter().map(claim).collect::<Result<Vec<_>>>()?;
        ensure!(
            payees.len() == terms.exits
                && payees.windows(2).all(|p| p[0].recipient < p[1].recipient),
            "expected distinct ordered withdrawals"
        );
        for withdrawal in &self.claims {
            let Envelope::SingleSpend { spend, .. } = withdrawal else {
                bail!("expected withdrawal")
            };
            ensure!(spend.anchor == ledger.tree().len(), "stale withdrawal");
            ledger.apply_at(terms.settled(), withdrawal)?;
        }
        ensure!(
            ledger.balance() == 0
                && ledger.batch_fees() == 0
                && ledger.payouts().len() == terms.exits
                && ledger.spent_count() == ledger.notes().len()
                && ledger.tree().len() as usize == terms.funders + 2 * self.transfers()?,
            "round did not close"
        );
        Ok(payees)
    }
}

pub(crate) fn claim(env: &Envelope) -> Result<Payout> {
    let Envelope::SingleSpend { spend, .. } = env else {
        bail!("expected single withdrawal")
    };
    let payout = spend.payout.context("missing withdrawal")?;
    ensure!(
        spend.fee == 0
            && spend.notes.is_empty()
            && spend.second_nullifier.is_none_or(|n| spend.nullifier < n)
            && payout.sats > 0,
        "invalid withdrawal plan"
    );
    Ok(payout)
}

pub(crate) fn payments(env: &Envelope) -> Result<&[SpendBody]> {
    match env {
        Envelope::SingleSpend { spend, .. } => Ok(std::slice::from_ref(spend)),
        Envelope::AggBatch { spends, .. } if spends.len() == AGG_WIDTH => Ok(spends),
        _ => bail!("unsupported payment proof"),
    }
}

pub(crate) fn apply_batch(ledger: &mut Ledger, height: u32, env: &Envelope) -> Result<()> {
    let balance = ledger.balance();
    let spends = payments(env)?;
    ensure!(
        spends.windows(2).all(|p| p[0].nullifier < p[1].nullifier)
            && spends.iter().all(|s| s.anchor == ledger.tree().len()
                && s.second_nullifier.is_none_or(|other| s.nullifier < other)
                && s.payout.is_none()
                && s.fee == 0
                && s.notes.len() == 2
                && s.notes[0].commitment < s.notes[1].commitment),
        "invalid private payment shape"
    );
    ledger.apply_at(height, env)?;
    ensure!(
        ledger.balance() == balance && ledger.payouts().is_empty(),
        "payment changed the pooled total"
    );
    ledger.bind_payments(&env.encode()?);
    Ok(())
}
