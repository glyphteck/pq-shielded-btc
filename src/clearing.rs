//! A finite round of private payments followed by one atomic bitcoin settlement.
//! No partial group, proposed withdrawal or published proof grants bitcoin credit.
use crate::{
    chain::SETTLED,
    ledger::{Envelope, Ledger, SpendBody},
    pqsb::Destination,
    settlement::{CAPACITY, DENOMINATION, EXITS, PARTICIPANTS, PRINCIPAL, Partitions, Row, bind},
};
use anyhow::{Context, Result, bail, ensure};
use glyphteck_regtest::Coin;

pub(crate) const LAYERS: usize = 2;
pub(crate) const TRANSFERS: usize = PARTICIPANTS * LAYERS;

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

/// Public envelopes. Both layers are immutable before the first exit proof.
/// Withdrawals all spend against the same last root.
pub(crate) struct Transcript {
    pub batches: [Envelope; LAYERS],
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

    pub fn pack(&self) -> Result<Partitions> {
        ensure!(self.claims.len() == EXITS, "incomplete withdrawal set");
        let mut bytes = Vec::with_capacity(CAPACITY);
        for item in self.envelopes() {
            let raw = item.encode()?;
            ensure!(
                bytes.len() + 4 + raw.len() <= CAPACITY,
                "publication exceeds the quote"
            );
            bytes.extend(u32::try_from(raw.len())?.to_le_bytes());
            bytes.extend(raw);
        }
        bytes.resize(CAPACITY, 0);
        Partitions::new(bytes)
    }

    pub fn read(parts: &Partitions) -> Result<Self> {
        let mut bytes = parts.bytes();
        let mut next = || -> Result<Envelope> {
            let (n, rest) = bytes
                .split_first_chunk::<4>()
                .context("missing envelope length")?;
            let (raw, rest) = rest
                .split_at_checked(u32::from_le_bytes(*n) as usize)
                .context("incomplete envelope")?;
            let env = Envelope::decode(raw)?;
            ensure!(env.encode()? == raw, "non-canonical envelope");
            bytes = rest;
            Ok(env)
        };
        let batches = [next()?, next()?];
        let claims = (0..EXITS).map(|_| next()).collect::<Result<_>>()?;
        ensure!(
            bytes.iter().all(|&b| b == 0),
            "unexpected data after withdrawals"
        );
        Ok(Self { batches, claims })
    }

    /// Validate the complete transcript before deriving the authorized bitcoin outputs.
    pub fn apply(&self, ledger: &mut Ledger, rows: &[Row]) -> Result<Vec<Destination>> {
        bind(ledger, rows)?;
        for batch in &self.batches {
            apply_batch(ledger, batch)?;
        }
        let payees = self.claims.iter().map(claim).collect::<Result<Vec<_>>>()?;
        ensure!(
            payees.len() == EXITS && payees.windows(2).all(|p| p[0] < p[1]),
            "expected distinct ordered withdrawals"
        );
        for withdrawal in &self.claims {
            let Envelope::SingleSpend { spend, .. } = withdrawal else {
                bail!("expected withdrawal")
            };
            ensure!(spend.anchor == ledger.tree().len(), "stale withdrawal");
            ledger.apply_at(SETTLED, withdrawal)?;
        }
        ensure!(
            ledger.balance() == 0
                && ledger.batch_fees() == 0
                && ledger.payouts().len() == EXITS
                && ledger.spent_count() == ledger.notes().len()
                && ledger.tree().len() as usize == PARTICIPANTS + 2 * TRANSFERS,
            "round did not close"
        );
        Ok(payees)
    }
}

pub(crate) fn claim(env: &Envelope) -> Result<Destination> {
    let Envelope::SingleSpend { spend, .. } = env else {
        bail!("expected single withdrawal")
    };
    let payout = spend.payout.context("missing withdrawal")?;
    ensure!(
        spend.fee == 0
            && spend.notes.is_empty()
            && spend.second_nullifier.is_some_and(|n| spend.nullifier < n)
            && payout.sats == DENOMINATION,
        "invalid withdrawal plan"
    );
    Ok(payout.recipient)
}

pub(crate) fn payments(env: &Envelope) -> Result<&[SpendBody]> {
    let Envelope::AggBatch { spends, .. } = env else {
        bail!("expected private batch")
    };
    Ok(spends)
}

pub(crate) fn apply_batch(ledger: &mut Ledger, env: &Envelope) -> Result<()> {
    let spends = payments(env)?;
    ensure!(
        spends.len() == PARTICIPANTS
            && spends.windows(2).all(|p| p[0].nullifier < p[1].nullifier)
            && spends.iter().all(|s| s.anchor == ledger.tree().len()
                && s.second_nullifier.is_none()
                && s.payout.is_none()
                && s.fee == 0
                && s.notes.len() == 2
                && s.notes[0].commitment < s.notes[1].commitment),
        "invalid private payment shape"
    );
    ledger.apply_at(SETTLED, env)?;
    ensure!(
        ledger.balance() == PRINCIPAL * PARTICIPANTS as u64 && ledger.payouts().is_empty(),
        "payment changed the pooled total"
    );
    ledger.bind_payments(&env.encode()?);
    Ok(())
}
