//! A finite round of private payments followed by one atomic bitcoin settlement.
//! No partial group, proposed withdrawal or published proof grants bitcoin credit.
use crate::{
    ledger::{Envelope, Ledger, MAX_BATCH_SPENDS, Payout, SpendBody},
    plan::Terms,
    settlement::{Row, bind},
    witness::WitnessPlan,
};
use anyhow::{Context, Result, bail, ensure};
use glyphteck_regtest::Coin;

#[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Settlement {
    /// The one transaction which commits all the withdrawals.
    pub height: u32,
    /// Private spends. Either one or two recipients can occupy their outputs.
    pub transfers: usize,
    pub groups: crate::visibility::PublicGroups,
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
    pub windows: Vec<PaymentWindow>,
    pub claims: Vec<Envelope>,
}

impl Transcript {
    pub(crate) fn envelopes(&self) -> impl Iterator<Item = &Envelope> {
        self.windows
            .iter()
            .flat_map(|w| &w.groups)
            .chain(&self.claims)
    }

    /// Before signing, wallets verify that the coordinator used the agreed
    /// proof profile for every recursive group. Single proofs have no root.
    pub(crate) fn check_profile(&self, root: crate::agg::Root) -> Result<()> {
        for envelope in self.envelopes() {
            if let Envelope::AggBatch {
                verifier_id,
                spends,
                ..
            } = envelope
            {
                let shape = spends.first().context("missing spend")?.shape()?;
                let width = crate::statement::width(spends.len())?;
                let pin = crate::chain::verifier(root, shape, width)?;
                ensure!(
                    *verifier_id == crate::ledger::agg_verifier_id(root, shape, width, pin),
                    "different proof profile"
                );
            }
        }
        Ok(())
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

    pub fn transfers(&self) -> usize {
        self.windows.iter().map(PaymentWindow::len).sum()
    }

    pub fn pack(&self, terms: Terms) -> Result<WitnessPlan> {
        ensure!(!self.windows.is_empty(), "missing payments");
        self.payees(terms)?;
        let mut bytes = frames(self.envelopes())?;
        ensure!(
            bytes.len() <= terms.capacity(),
            "publication exceeds the quote"
        );
        bytes.resize(terms.capacity(), 0);
        WitnessPlan::new(terms, bytes)
    }

    pub fn read(parts: &WitnessPlan) -> Result<Self> {
        let mut batches = read_frames(parts.bytes())?;
        // Every payment produces two notes. Only terminal withdrawals have
        // no notes. One envelope can now settle many distinct payees.
        let split = batches.iter().position(|env| matches!(env,
            Envelope::AggBatch {spends,..} if spends.first().is_some_and(|s| s.notes.is_empty())
        )).context("missing withdrawal group")?;
        ensure!(split > 0, "missing payment window");
        let claims = batches.split_off(split);
        // Equal anchors identify the groups in a window. A completed
        // window always advances the tree by two notes per real payment.
        let mut windows = Vec::new();
        let mut groups = Vec::new();
        let mut previous = None;
        for batch in batches {
            let anchor = batch
                .spends()
                .first()
                .context("empty payment group")?
                .anchor;
            if previous.is_some_and(|a| a != anchor) {
                windows.push(PaymentWindow::new(std::mem::take(&mut groups))?);
            }
            groups.push(batch);
            previous = Some(anchor);
        }
        windows.push(PaymentWindow::new(groups)?);
        let transcript = Self { windows, claims };
        transcript.payees(parts.terms)?;
        Ok(transcript)
    }

    /// Group once by proof relation and then by destination. A group can
    /// continue at the same arity only when the previous proof was full.
    pub fn withdrawals(&self) -> Result<Vec<&SpendBody>> {
        let mut bodies = Vec::new();
        let mut previous = None;
        let mut group = None;
        for env in &self.claims {
            let Envelope::AggBatch { spends, .. } = env else {
                bail!("expected withdrawal batch")
            };
            let shape = spends.first().context("empty claim group")?.shape()?;
            ensure!(
                !shape.is_payment() && spends.len() <= MAX_BATCH_SPENDS,
                "invalid withdrawal group"
            );
            if let Some((last, full)) = group {
                ensure!(
                    last < shape || (last == shape && full),
                    "noncanonical withdrawal groups"
                );
            }
            group = Some((shape, spends.len() == MAX_BATCH_SPENDS));
            for spend in spends {
                let payout = claim(spend)?;
                let key = (shape, payout.recipient);
                ensure!(
                    spend.shape()? == shape && previous.is_none_or(|p| p < key),
                    "unordered withdrawal"
                );
                previous = Some(key);
                bodies.push(spend);
            }
        }
        Ok(bodies)
    }

    pub fn payees(&self, terms: Terms) -> Result<Vec<Payout>> {
        let mut payees = self
            .withdrawals()?
            .into_iter()
            .map(claim)
            .collect::<Result<Vec<_>>>()?;
        payees.sort_unstable_by_key(|p| p.recipient);
        ensure!(
            payees.len() == terms.exits
                && payees.windows(2).all(|p| p[0].recipient != p[1].recipient),
            "wrong or duplicate payees"
        );
        Ok(payees)
    }

    /// Validate the complete transcript before deriving the authorized bitcoin outputs.
    pub fn apply(&self, terms: Terms, ledger: &mut Ledger, rows: &[Row]) -> Result<Vec<Payout>> {
        ensure!(!self.windows.is_empty(), "missing payments");
        bind(terms, ledger, rows)?;
        let payees = self.payees(terms)?;
        let mut note_bytes = None;
        for window in &self.windows {
            for note in window.spends().flat_map(|s| &s.notes) {
                ensure!(
                    *note_bytes.get_or_insert(note.memo.wire_len()) == note.memo.wire_len(),
                    "mixed note sizes in round"
                );
            }
            window.apply(ledger, terms.settled())?;
        }
        ensure!(
            self.withdrawals()?
                .iter()
                .all(|s| s.anchor == ledger.tree().len()),
            "stale withdrawal"
        );
        ledger.apply_spends(terms.settled(), &self.claims)?;
        ensure!(
            ledger.balance() == 0
                && ledger.batch_fees() == 0
                && ledger.payouts().len() == terms.exits
                && ledger.spent_count() == ledger.notes().len()
                && ledger.tree().len() as usize == terms.funders + 2 * self.transfers(),
            "round did not close"
        );
        Ok(payees)
    }
}

pub(crate) fn claim(spend: &SpendBody) -> Result<Payout> {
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

fn frames<'a>(envelopes: impl IntoIterator<Item = &'a Envelope>) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for env in envelopes {
        let raw = env.encode()?;
        bytes.extend(u32::try_from(raw.len())?.to_le_bytes());
        bytes.extend(raw);
    }
    Ok(bytes)
}

fn read_frames(mut bytes: &[u8]) -> Result<Vec<Envelope>> {
    let mut groups = Vec::new();
    while let Some((length, rest)) = bytes.split_first_chunk::<4>() {
        let n = u32::from_le_bytes(*length) as usize;
        if n == 0 {
            break;
        }
        let (raw, rest) = rest.split_at_checked(n).context("incomplete envelope")?;
        let env = Envelope::decode(raw)?;
        ensure!(env.encode()? == raw, "non-canonical envelope");
        groups.push(env);
        bytes = rest;
    }
    ensure!(bytes.iter().all(|&b| b == 0), "unexpected trailing data");
    Ok(groups)
}

/// A payment window has one tree anchor. Independent senders may spend
/// one or two notes. Each arity uses its own pinned proof, in ascending
/// input count. Only the entire window advances the pool and note tree.
pub struct PaymentWindow {
    pub(crate) groups: Vec<Envelope>,
}

impl PaymentWindow {
    /// Prefix a payment with the complete public credit records (including
    /// encrypted recovery data). Their backing is checked independently.
    /// An ordinary payment reader rejects this format until it has the
    /// authorized credit list in the same order.
    pub fn encode_with_credits(&self, credits: &[crate::ledger::DepositBody]) -> Result<Vec<u8>> {
        let mut bytes = Self::credit_frames(credits)?;
        bytes.extend(self.encode()?);
        Ok(bytes)
    }

    pub(crate) fn credit_frames(credits: &[crate::ledger::DepositBody]) -> Result<Vec<u8>> {
        ensure!(
            (1..=2 * MAX_BATCH_SPENDS).contains(&credits.len()),
            "invalid credit count"
        );
        let entries = credits
            .iter()
            .cloned()
            .map(Envelope::Deposit)
            .collect::<Vec<_>>();
        frames(&entries)
    }

    pub fn new(groups: Vec<Envelope>) -> Result<Self> {
        ensure!(
            (1..=2).contains(&groups.len()),
            "invalid payment group count"
        );
        let window = Self { groups };
        let count = window.len();
        let anchor = window
            .spends()
            .next()
            .context("empty payment window")?
            .anchor;
        ensure!(
            window.spends().all(|s| s.anchor == anchor),
            "mixed payment anchors"
        );
        ensure!(
            (1..=MAX_BATCH_SPENDS).contains(&count),
            "invalid payment count"
        );
        let mut previous = None;
        for env in &window.groups {
            ensure!(
                matches!(env, Envelope::SingleSpend { .. }) == (count == 1),
                "wrong payment proof type"
            );
            let spends = env.spends();
            let shape = spends.first().context("missing transfer")?.shape()?;
            ensure!(
                shape.is_payment() && previous.is_none_or(|p| p < shape),
                "unordered payment groups"
            );
            for spend in spends {
                ensure!(
                    spend.shape()? == shape
                        && spend.payout.is_none()
                        && spend.fee == 0
                        && spend
                            .second_nullifier
                            .is_none_or(|other| spend.nullifier < other)
                        && spend.notes[0].commitment < spend.notes[1].commitment,
                    "invalid private payment shape"
                );
            }
            ensure!(
                spends.windows(2).all(|p| p[0].nullifier < p[1].nullifier),
                "unordered payment markers"
            );
            previous = Some(shape);
        }
        Ok(window)
    }

    pub fn spends(&self) -> impl Iterator<Item = &SpendBody> {
        self.groups.iter().flat_map(Envelope::spends)
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn len(&self) -> usize {
        self.groups.iter().map(|g| g.spends().len()).sum()
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        frames(&self.groups)
    }

    pub(crate) fn padded(bytes: &[u8]) -> Result<Self> {
        Self::new(read_frames(bytes)?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let window = Self::padded(bytes)?;
        ensure!(
            window.encode()? == bytes,
            "unexpected payment window padding"
        );
        Ok(window)
    }

    pub fn apply(&self, ledger: &mut Ledger, height: u32) -> Result<()> {
        ensure!(
            self.spends().all(|s| s.anchor == ledger.tree().len()),
            "stale payment window"
        );
        let binding = ledger.pool();
        self.apply_bound(ledger, height, binding)
    }

    pub(crate) fn apply_bound(
        &self,
        ledger: &mut Ledger,
        height: u32,
        binding: crate::spend_air::Hash,
    ) -> Result<()> {
        let ordered = self
            .groups
            .iter()
            .map(Envelope::encode)
            .collect::<Result<Vec<_>>>()?;
        ledger.apply_bound(height, binding, &self.groups)?;
        for bytes in ordered {
            ledger.bind_payments(&bytes);
        }
        Ok(())
    }
}
