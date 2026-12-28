//! One holder can restore a complete, already authorized transaction chain.
//! Recover from issued shares or the approved payout seen by the local node.
//! No signing operation, new proof or proposed payment is accepted here.
mod contribution;
pub(crate) use contribution::{Authorization, Evidence, Review, Share};

use crate::{
    chain::Chain,
    clearing::Transcript,
    index::FundingProof,
    plan::Terms,
    pqsb::{Purpose, verify_inputs},
    settlement::{distribution, read_publication},
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Transaction, TxOut, Wtxid,
    consensus::{deserialize, encode::serialize_hex},
};
use glyphteck_delivery::recovery::Backup;
use glyphteck_regtest::Coin;
use serde::{Deserialize, Serialize};

/// Approved after each wallet has checked its own payment and withdrawal.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Distribution {
    pub coins: Vec<Coin>,
    pub outputs: Vec<TxOut>,
    pub publication: Vec<Transaction>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Saved {
    terms: Terms,
    network: bitcoin::Network,
    publication: Vec<Transaction>,
    settlement: Transaction,
}

/// Signed transactions in dependency order. An export contains the complete
/// package. A regtest recovery may omit an already confirmed prefix.
/// Only a confirmed payout gives the recipient a bitcoin output.
#[derive(Serialize, Deserialize)]
pub struct PendingSettlement {
    pub publication: Vec<Transaction>,
    pub settlement: Transaction,
}

impl PendingSettlement {
    /// Only bitcoin transactions. No wallet, index, approval or backup.
    pub fn raw(&self) -> Vec<String> {
        self.publication
            .iter()
            .chain([&self.settlement])
            .map(serialize_hex)
            .collect()
    }

    /// Decoding is not approval. Check the complete package against deposits,
    /// proofs, payouts and current Bitcoin Core policy before returning work.
    pub(crate) fn decode(raw: Vec<String>) -> Result<Self> {
        let mut publication = raw
            .into_iter()
            .map(|s| Ok(deserialize::<Transaction>(&hex::decode(s)?)?))
            .collect::<Result<Vec<_>>>()?;
        let settlement = publication.pop().context("empty settlement package")?;
        ensure!(
            !publication.is_empty() && crate::settlement::is_distribution(&settlement),
            "missing publication or settlement"
        );
        Ok(Self {
            publication,
            settlement,
        })
    }
}

const PURPOSE: &[u8] = b"glyphteck/stock/signed-package/v2";

impl Distribution {
    /// Save a complete, checked package before any parent leaves the wallets.
    pub fn retain(&self, seed: &Backup, active: &FundingProof, tx: &Transaction) -> Result<Wtxid> {
        let saved = Saved {
            terms: active.terms,
            network: active.network,
            publication: self.publication.clone(),
            settlement: tx.clone(),
        };
        ensure!(
            saved.distribution(&active.opening()?.coins)? == *self,
            "unapproved distribution"
        );
        saved.pin(seed)?;
        Ok(tx.compute_wtxid())
    }
}

impl Saved {
    /// Normal delivery and a checked recovery share a single immutable record.
    fn pin(&self, seed: &Backup) -> Result<()> {
        let original = seed
            .reopen()?
            .remember("settlement", PURPOSE, || Ok(self.clone()))?;
        ensure!(original == *self, "different signed package already stored");
        Ok(())
    }

    fn load(seed: &Backup) -> Result<Self> {
        seed.reopen()?.remember("settlement", PURPOSE, || {
            bail!("missing signed settlement package")
        })
    }
    fn check(&self, active: &Chain) -> Result<Distribution> {
        ensure!(
            self.network == bitcoin::Network::Regtest && self.terms == active.terms,
            "different funding terms"
        );
        ensure!(
            self.publication.starts_with(active.publication_prefix()?),
            "conflicting publication history"
        );
        self.distribution(&active.deposits()?.coins)
    }

    fn distribution(&self, sources: &[Coin]) -> Result<Distribution> {
        let carriers = read_publication(self.terms, sources, &self.publication)?;
        // These exact encrypted records were proof-checked at approval. Check
        // the public funding graph, ordered claims, digest and fee again. The
        // public reader independently verifies all proofs before settlement.
        let transcript = Transcript::read(&carriers.parts)?;
        let payees = transcript.payees(self.terms)?;
        let outputs = distribution(&carriers.parts, &carriers.coins, &payees)?;
        verify_inputs(&carriers.coins, &self.settlement, &outputs, Purpose::Joint)?;
        Ok(Distribution {
            coins: carriers.coins,
            outputs,
            publication: self.publication.clone(),
        })
    }
}

/// Restore the complete signed transaction set, without an indexer, peer,
/// coordinator or signer. The caller checks current chain state before use.
pub(crate) fn complete(seed: &Backup, network: bitcoin::Network) -> Result<PendingSettlement> {
    let saved = Saved::load(seed)?;
    ensure!(saved.network == network, "wrong recovery network");
    Ok(PendingSettlement {
        publication: saved.publication,
        settlement: saved.settlement,
    })
}

/// Read a holder's encrypted live record and return only the missing suffix.
/// Supply the current disconnected Core chain starting at height one, after
/// deposits and cancellations. Untrusted blocks do not establish consensus.
/// An absent package, different deposit, conflict or completed round stops here.
pub fn recover_settlement(seed: &Backup, blocks: &[String]) -> Result<PendingSettlement> {
    let mut saved = Saved::load(seed)?;
    let t = saved.terms;
    let terms = Terms::new(t.funders, t.refunds, t.exits, t.layout)?;
    let active = Chain::from_blocks(Chain::decode(blocks)?, terms)?;
    saved.check(&active)?;
    let confirmed = active.publication_prefix()?.len();
    Ok(PendingSettlement {
        publication: saved.publication.split_off(confirmed),
        settlement: saved.settlement,
    })
}

#[cfg(test)]
#[path = "../tests/rounds/settlement_handoff.rs"]
mod settlement_handoff;
