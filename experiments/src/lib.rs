//! A shielded transfer published by a SHRINCS spend on a private regtest chain.
mod funding;
pub mod pool;
mod publication;
mod regtest;
mod transfer;

use anyhow::{Context, Result, ensure};
use bitcoin::{Block, ScriptBuf, consensus::deserialize, hashes::Hash};
use regtest::Node;
use sba_core::{
    envelope::{PROOF_LEN, TransferEnvelope},
    event::EventKind,
};
use sba_indexer::{ChainSource, Deployment, Indexer, RejectReason, ReplayState};
use serde::{Deserialize, Serialize};
use transfer::{ACTIVATION, BURN, DEPOSITS, FIRST_ATTEMPT, PAYOUT, VALUE, WITHDRAWAL};
pub use transfer::{WalletScan, classical, create};

#[cfg(test)]
mod tests;

/// Only public deployment data and complete consensus-encoded blocks after genesis.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    deployment: Deployment,
    blocks: Vec<String>,
}

/// All public measurements are taken from validated blocks. No wallet seeds are needed.
pub struct Replay {
    pub payment: bitcoin::Txid,
    pub withdrawal: bitcoin::Txid,
    pub payout: bitcoin::Txid,
    pub proof_bytes: usize,
    pub signature_bytes: usize,
    pub envelope_bytes: usize,
    pub virtual_bytes: usize,
    pub blocks: usize,
    pub withdrawn: u64,
    pub supply: u64,
}

impl Bundle {
    fn indexer(&self) -> Result<Indexer> {
        let boundary = self
            .deployment
            .boundary
            .as_ref()
            .context("missing dev vault")?;
        let vault = ScriptBuf::from_hex(&boundary.vault_script_hex)?;
        ensure!(
            self.deployment == transfer::profile(&vault)?,
            "unexpected deployment"
        );
        ensure!(
            self.blocks.len() == PAYOUT as usize,
            "unexpected block count"
        );
        Ok(Indexer::new(
            self.deployment.clone(),
            self.deployment.verifier()?,
            ReplayState::new(),
        ))
    }

    /// Validate the chain from genesis with a fresh HashCover node and shielded indexer.
    pub fn replay(&self) -> Result<Replay> {
        let mut index = self.indexer()?;
        let start = (FIRST_ATTEMPT - 1) as usize;
        let node = Node::start()?;
        for raw in &self.blocks[..start] {
            node.submit(raw)?;
        }
        let initial = index.sync(&node.rpc)?;
        ensure!(initial.accepted == DEPOSITS as usize && initial.rejected == 0);
        ensure!(
            index
                .state
                .events
                .iter()
                .all(|event| event.kind == EventKind::Mint
                    && event.v_pub == VALUE
                    && event.height == ACTIVATION)
        );
        let funding_block = node.block(ACTIVATION)?;
        let parent = funding_block
            .txdata
            .iter()
            .find(|tx| {
                tx.output.first().is_some_and(|output| {
                    output.script_pubkey.witness_version() == Some(bitcoin::WitnessVersion::V2)
                })
            })
            .context("missing fee funding transaction")?;
        let mut transfers = Vec::new();
        let mut payment = None;
        let expected = [
            Some(RejectReason::ProofInvalid),
            None,
            Some(RejectReason::SpentNullifier),
        ];
        for (vout, (raw, failure)) in self.blocks[start..].iter().zip(expected).enumerate() {
            let block: Block = deserialize(&hex::decode(raw)?)?;
            let (tx, bytes) = funding::carrier(&block)?;
            publication::check(tx, parent, vout as u32, &bytes)?;
            let envelope = TransferEnvelope::parse(&bytes)?;
            if failure.is_none() {
                publication::check_binding(&node, tx, &envelope)?;
            }
            node.submit(raw)?;
            ensure!(node.rpc.tip()?.hash == block.block_hash());
            let report = index.sync(&node.rpc)?;
            let id = tx.compute_txid();
            if let Some(reason) = failure {
                ensure!(report.rejected == 1 && report.accepted == 0);
                let rejected = index.state.rejections.last().context("missing rejection")?;
                ensure!(
                    rejected.txid == id.to_byte_array() && rejected.reason == reason.to_string()
                );
            } else {
                ensure!(report.accepted == 1 && report.rejected == 0);
                let event = index
                    .state
                    .events
                    .last()
                    .context("missing accepted transfer")?;
                ensure!(event.kind == EventKind::Transfer && event.txid == id.to_byte_array());
                payment = Some((id, tx.vsize(), bytes.len()));
            }
            transfers.push(envelope);
        }
        transfers[0].proof[0] ^= 1;
        ensure!(
            transfers[0] == transfers[1] && transfers[1] == transfers[2],
            "expected one corrupted proof and two copies of the same transfer"
        );
        for raw in &self.blocks[start + publication::ATTEMPTS..] {
            node.submit(raw)?;
        }
        let report = index.sync(&node.rpc)?;
        ensure!(report.tip == Some(PAYOUT) && report.accepted == 1 && report.rejected == 0);
        let burn = node.block(BURN)?;
        let (tx, envelope) = funding::carrier(&burn)?;
        publication::check(tx, parent, publication::ATTEMPTS as u32, &envelope)?;
        let event = index.state.events.last().context("missing withdrawal")?;
        ensure!(event.kind == EventKind::Burn && event.txid == tx.compute_txid().to_byte_array());
        ensure!(event.v_pub == WITHDRAWAL && index.state.vault.is_released(&event.h_body));
        let backing = index.state.backing(PAYOUT);
        ensure!(backing.halt().is_none() && index.state.pending_burns().is_empty());
        ensure!(backing.supply == u64::from(DEPOSITS) * VALUE - WITHDRAWAL);
        let [payout] = index.state.vault.spends.as_slice() else {
            anyhow::bail!("expected exactly one payout")
        };
        ensure!(payout.height == PAYOUT && payout.released_total() == WITHDRAWAL);
        node.stop()?;
        let (payment, virtual_bytes, envelope_bytes) = payment.context("missing payment")?;
        Ok(Replay {
            payment,
            virtual_bytes,
            envelope_bytes,
            withdrawal: tx.compute_txid(),
            payout: bitcoin::Txid::from_byte_array(payout.txid),
            proof_bytes: PROOF_LEN,
            signature_bytes: bdk_shrincs::STATELESS_SIGNATURE_SIZE,
            blocks: self.blocks.len(),
            withdrawn: event.v_pub,
            supply: backing.supply,
        })
    }
}
