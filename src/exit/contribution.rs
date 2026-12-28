//! A coordinator may vanish between the last signature and delivery.
//! A recipient can retain its reviewed roster before the signers prepare
//! a common draft. Only a funder can recover a missing *local* share.
//! Its own one-time record remains the only source of that signature.
use super::*;
use crate::{
    index::Verified,
    joint::{Policy, preflight},
    ledger::hash_domain,
    pqsb,
};
use bitcoin::{Network, TxIn, absolute::LockTime, transaction::Version};
use glyphteck_delivery::{
    local::{decode, encode},
    recovery::Store,
};
use std::collections::HashMap;

const DOMAIN: &[u8] = b"glyphteck/stock/approved-contribution/v2";

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Share {
    agreement: [u8; 32],
    at: LockTime,
    input: TxIn,
}

impl Share {
    // Small separate files. Never send someone the private decision store.
    pub(crate) fn export(&self) -> Result<String> {
        Ok(hex::encode(encode(self)?))
    }

    pub(crate) fn read(hex: &str) -> Result<Self> {
        ensure!(hex.len() <= 16_384, "oversize contribution");
        let share: Self = decode(&hex::decode(hex)?)?;
        ensure!(share.export()? == hex, "noncanonical contribution");
        Ok(share)
    }
}

// The signed publication and its exact payout plan are immutable before
// the first attempt. Only a funding wallet has an input to prepare.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Review {
    network: Network,
    terms: Terms,
    plan: Distribution,
    signer: Option<Signer>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Signer {
    key_slot: usize,
    reserve: usize,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
struct Selection {
    number: u32,
    sequence: u32,
}

/// Reconstructed from the review and the one selection for this wallet.
/// Holding an authorization alone never implies that a signature exists.
pub(crate) struct Authorization {
    pub(crate) review: Review,
    draft: Option<Transaction>,
}

/// Either the completed inputs have been delivered to this holder, or a
/// bitcoin node has actually seen a spend of the approved reserves.
#[derive(Serialize, Deserialize)]
pub(crate) enum Evidence {
    Contributions(Vec<Share>),
    Observed,
}

impl Distribution {
    pub(crate) fn agreement(&self, network: Network, at: LockTime) -> Result<[u8; 32]> {
        let ids = self
            .publication
            .iter()
            .map(Transaction::compute_wtxid)
            .collect::<Vec<_>>();
        Ok(hash_domain(
            DOMAIN,
            &[&encode(&(
                network,
                Version::ONE,
                at,
                &self.coins,
                &self.outputs,
                ids,
            ))?],
        ))
    }

    /// Restore the original order from the independently reviewed deposits.
    /// The agreement tag is only a grouping check. Bitcoin Core must check
    /// scripts and signatures on the final transaction before any relay.
    pub(crate) fn assemble(
        &self,
        network: Network,
        at: LockTime,
        shares: Vec<Share>,
    ) -> Result<Transaction> {
        ensure!(shares.len() == self.coins.len(), "incomplete funding group");
        let agreement = self.agreement(network, at)?;
        let mut inputs = HashMap::new();
        for share in shares {
            ensure!(
                share.at == at && share.agreement == agreement,
                "different signing agreement"
            );
            ensure!(
                inputs
                    .insert(share.input.previous_output, share.input)
                    .is_none(),
                "duplicate contribution"
            );
        }
        let input = self
            .coins
            .iter()
            .map(|coin| inputs.remove(&coin.point).context("missing contribution"))
            .collect::<Result<Vec<_>>>()?;
        let tx = Transaction {
            version: Version::ONE,
            lock_time: at,
            input,
            output: self.outputs.clone(),
        };
        verify_inputs(&self.coins, &tx, &self.outputs, Purpose::Joint)?;
        Ok(tx)
    }
}

const REVIEW: &[u8] = b"glyphteck/stock/review/v1";

impl Review {
    pub(crate) fn retain(
        seed: &Backup,
        funding: &FundingProof,
        plan: &Distribution,
        funder: Option<(usize, &Coin)>,
    ) -> Result<()> {
        let signer = match funder {
            Some((key_slot, coin)) => {
                let reserve = plan
                    .coins
                    .iter()
                    .position(|c| c == coin)
                    .context("reserve not in this settlement")?;
                Some(Signer { key_slot, reserve })
            }
            None => None,
        };
        let (network, terms) = (funding.network, funding.terms);
        let saved: Self = seed.reopen()?.remember("settlement-review", REVIEW, || {
            Ok(Self {
                network,
                terms,
                plan: plan.clone(),
                signer,
            })
        })?;
        ensure!(
            saved.network == network
                && saved.terms == terms
                && saved.plan == *plan
                && saved.signer == signer,
            "different settlement review already retained"
        );
        Ok(())
    }

    pub(crate) fn reopen(seed: &Backup, network: Network) -> Result<Self> {
        let saved: Self = seed
            .reopen()?
            .recall("settlement-review", REVIEW)?
            .context("missing settlement review")?;
        ensure!(saved.network == network, "wrong contribution network");
        Ok(saved)
    }

    fn reserve(&self) -> Result<(usize, &Coin)> {
        let signer = self
            .signer
            .as_ref()
            .context("recipient has no signing slot")?;
        Ok((
            signer.key_slot,
            self.plan
                .coins
                .get(signer.reserve)
                .context("missing reserve")?,
        ))
    }

    fn key(&self, store: &Store) -> Result<Backup> {
        let (slot, _) = self.reserve()?;
        store.existing(&format!("coin-{slot}"))
    }

    fn binding(&self) -> Result<[u8; 32]> {
        self.plan.agreement(self.network, LockTime::ZERO)
    }

    fn proposal(&self, number: u32) -> Result<Transaction> {
        let (_, coin) = self.reserve()?;
        Ok(crate::joint::proposal(
            coin,
            &self.plan.outputs,
            crate::joint::draft_time(number)?,
        ))
    }

    pub(crate) fn agreement(&self, number: u32) -> Result<[u8; 32]> {
        self.plan
            .agreement(self.network, crate::joint::draft_time(number)?)
    }

    /// Only a previously reviewed plan can be probed. New work may
    /// take time, but it neither commits a one-use key nor signs a spend.
    pub(crate) fn probe(&self, seed: &Backup, store: &Store, number: u32) -> Result<bool> {
        let (_, coin) = self.reserve()?;
        let draft = self.proposal(number)?;
        let chosen: Option<Selection> = seed
            .reopen()?
            .recall("settlement-selection", &self.binding()?)?;
        if let Some(selected) = &chosen {
            ensure!(selected.number == number, "another draft already selected");
        }
        let key = self.key(store)?;
        match pqsb::readiness(&key, coin, &draft)? {
            pqsb::Readiness::Ready(_) => Ok(true),
            pqsb::Readiness::Rejected => Ok(false),
            pqsb::Readiness::Untried => {
                ensure!(chosen.is_none(), "missing selected preparation");
                Ok(pqsb::Key::restore(key)?.prepare(coin, &draft)?.is_some())
            }
        }
    }

    /// No caller can supply a transaction or sequence. The exact same
    /// journal entry is required during normal work and independent recovery.
    pub(crate) fn select(
        &self,
        seed: &Backup,
        store: &Store,
        number: u32,
        expected: [u8; 32],
    ) -> Result<()> {
        let (_, coin) = self.reserve()?;
        ensure!(
            self.agreement(number)? == expected,
            "different settlement agreement"
        );
        let draft = self.proposal(number)?;
        let pqsb::Readiness::Ready(sequence) = pqsb::readiness(&self.key(store)?, coin, &draft)?
        else {
            bail!("wallet has no successful preparation for this draft")
        };
        let selection = Selection { number, sequence };
        let saved: Selection =
            seed.reopen()?
                .remember("settlement-selection", &self.binding()?, || Ok(selection))?;
        ensure!(
            saved.number == number && saved.sequence == sequence,
            "different draft already selected"
        );
        Ok(())
    }

    /// A returning owner needs no coordinator-provided transaction.
    /// Verify the entire retained publication against today's active
    /// deposits, in chain order, before committing a one-use reserve.
    pub(crate) fn check_prepared(
        &self,
        node: &impl Policy,
        index: &crate::index::Index,
        tip: crate::index::Checkpoint,
    ) -> Result<(FundingProof, Vec<Coin>)> {
        let view = index.verify(self.network, tip)?;
        let parents = self
            .plan
            .publication
            .get(..self.terms.funders)
            .context("missing funding parents")?;
        let deposits = parents
            .iter()
            .map(|tx| {
                ensure!(tx.input.len() == 1, "invalid parent");
                Ok(tx.input[0].previous_output.txid)
            })
            .collect::<Result<Vec<_>>>()?;
        let funding = FundingProof::new(self.terms, index, &view, deposits)?;
        let mut opening = funding.opening()?;
        let p = read_publication(self.terms, &opening.coins, &self.plan.publication)?;
        let payments = Transcript::read(&p.parts)?;
        let payees = payments.apply(self.terms, &mut opening.ledger, &p.rows)?;
        ensure!(
            p.coins == self.plan.coins
                && distribution(&p.parts, &p.coins, &payees)? == self.plan.outputs,
            "changed settlement"
        );
        for tx in parents {
            node.check(&[(tx, pqsb::fee(&tx.output))])?;
        }
        node.require_funding(&funding, &opening.coins)?;
        Ok((funding, opening.coins))
    }
}

impl Authorization {
    pub(crate) fn reopen(seed: &Backup, network: Network) -> Result<Self> {
        let review = Review::reopen(seed, network)?;
        let draft = if review.signer.is_some() {
            let selected: Selection = seed
                .reopen()?
                .recall("settlement-selection", &review.binding()?)?
                .context("no settlement draft selected")?;
            let mut tx = review.proposal(selected.number)?;
            tx.input[0].sequence = bitcoin::Sequence(selected.sequence);
            Some(tx)
        } else {
            None
        };
        Ok(Self { review, draft })
    }

    /// The common identifier omits individual input sequences and local key slots.
    pub(crate) fn agreement(&self) -> Result<[u8; 32]> {
        let draft = self
            .draft
            .as_ref()
            .context("recipient has no signing slot")?;
        self.review
            .plan
            .agreement(self.review.network, draft.lock_time)
    }

    pub(crate) fn prepared(&self, expected: [u8; 32]) -> Result<(usize, &Coin, &Transaction)> {
        ensure!(
            self.agreement()? == expected,
            "different settlement agreement"
        );
        let (slot, coin) = self.review.reserve()?;
        Ok((
            slot,
            coin,
            self.draft.as_ref().context("no selected draft")?,
        ))
    }

    pub(crate) fn issued(&self, mut signed: Transaction) -> Result<Share> {
        let draft = self
            .draft
            .as_ref()
            .context("recipient has no signing slot")?;
        ensure!(signed.input.len() == 1, "expected one signature");
        let input = signed.input[0].clone();
        signed.input[0].witness.clear();
        ensure!(
            !input.witness.is_empty() && signed == *draft,
            "different signed input"
        );
        Ok(Share {
            agreement: self
                .review
                .plan
                .agreement(self.review.network, draft.lock_time)?,
            at: draft.lock_time,
            input,
        })
    }

    pub(crate) fn own(&self, store: &Store) -> Result<Share> {
        let key = self.review.key(store)?;
        self.recover(&key)
    }

    fn recover(&self, key: &Backup) -> Result<Share> {
        let signed = pqsb::completed(key)?.context("no completed contribution")?;
        self.issued(signed)
    }

    /// A reserve refund is also a spend. Match the entire reviewed payout,
    /// the exact roster and (for a signer) the original one-time decision.
    fn observed(
        self,
        store: &Store,
        node: &impl Policy,
        view: &Verified,
    ) -> Result<PendingSettlement> {
        let point = self
            .review
            .plan
            .coins
            .first()
            .context("missing reserve")?
            .point;
        let confirmed = view
            .transactions()
            .find(|tx| tx.input.iter().any(|i| i.previous_output == point));
        let settlement = match confirmed {
            Some(tx) => tx.clone(),
            None => node.with_pending(view.checkpoint(), &[point], |live| {
                live.spender(point)
                    .cloned()
                    .context("no observed settlement")
            })?,
        };
        verify_inputs(
            &self.review.plan.coins,
            &settlement,
            &self.review.plan.outputs,
            Purpose::Joint,
        )?;
        if self.draft.is_some() {
            let own = self.own(store)?;
            ensure!(
                own.at == settlement.lock_time && settlement.input.contains(&own.input),
                "different contribution in observed settlement"
            );
        }
        Ok(PendingSettlement {
            publication: self.review.plan.publication,
            settlement,
        })
    }

    /// Neither private messages nor mempool observations confer credit.
    /// Save the package only after the normal proof and Core checks so it
    /// remains available even after an eviction or chain reorganization.
    pub(crate) fn restore(
        self,
        seed: &Backup,
        store: &Store,
        node: &impl Policy,
        view: &Verified,
        evidence: Evidence,
    ) -> Result<PendingSettlement> {
        let (network, terms) = (self.review.network, self.review.terms);
        let pending = match evidence {
            Evidence::Contributions(peers) => {
                let signed = self.reassemble(store, peers)?;
                // These inputs may never have reached a validating node.
                preflight(node, view, &signed.publication, &signed.settlement)?;
                signed
            }
            Evidence::Observed => {
                let signed = self.observed(store, node, view)?;
                // The node must still have this exact spend. Other data
                // may be too expensive to relay today. Preserve the payout
                // independently of this node's fee or cluster policy.
                let state =
                    crate::joint::status(node, view, &signed.publication, &signed.settlement)?;
                ensure!(
                    !matches!(state.payout, crate::joint::PayoutLocation::Unseen),
                    "observed settlement disappeared"
                );
                signed
            }
        };
        let PendingSettlement {
            publication,
            settlement,
        } = pending;
        let saved = Saved {
            network,
            terms,
            publication,
            settlement,
        };
        saved.pin(seed)?;
        Ok(PendingSettlement {
            publication: saved.publication,
            settlement: saved.settlement,
        })
    }

    fn reassemble(self, store: &Store, mut peers: Vec<Share>) -> Result<PendingSettlement> {
        let at = match &self.draft {
            Some(draft) => {
                peers.push(self.own(store)?);
                draft.lock_time
            }
            // All public lock times and agreement tags must match. The
            // original reserve inputs and payout scripts come from the
            // wallet's own plan. Core then checks the signed transaction.
            None => peers.first().context("no contributions")?.at,
        };
        let settlement = self.review.plan.assemble(self.review.network, at, peers)?;
        Ok(PendingSettlement {
            publication: self.review.plan.publication,
            settlement,
        })
    }
}

#[cfg(test)]
#[path = "../../tests/rounds/contributions.rs"]
mod tests;
