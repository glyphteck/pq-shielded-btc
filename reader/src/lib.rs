//! Read only public blocks. Bitcoin and the shielded payment library own
//! settlement. The L1 decoder independently reconciles the verified receipt.
use anyhow::Result;
use glyphteck_bitcoin::bitcoin_vault::{self, History, Publication};
use pq_shielded_btc::{Settlement, StockRound};
use serde::Serialize;
use std::path::Path;

/// Public round totals only. No note, invoice key or personal balance.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultReport {
    history: History,
    note_root: String,
    commitments: u32,
    backing_sats: u64,
    backing_outputs: usize,
    live_outputs: usize,
    live_sats: u64,
    vbytes: usize,
    miner_sats: u64,
    publisher_net_sats: u64,
    settlement: Settlement,
}

pub fn replay(path: &Path) -> Result<VaultReport> {
    let transcript = StockRound::read(path)?;
    let receipt = transcript.replay()?;
    let publications = receipt.publications.iter().map(|item| Publication {
        height: item.height,
        output: item.output,
        payload: &item.payload,
    });
    let history = bitcoin_vault::reconcile(
        &transcript.blocks,
        receipt.tip,
        receipt.spends,
        publications,
    )
    .map_err(anyhow::Error::msg)?;
    Ok(VaultReport {
        history,
        note_root: hex::encode(receipt.note_root),
        commitments: receipt.commitments,
        backing_sats: receipt.backing_sats,
        backing_outputs: receipt.backing_outputs,
        live_outputs: receipt.live_outputs,
        live_sats: receipt.live_sats,
        vbytes: receipt.vbytes,
        miner_sats: receipt.miner_sats,
        publisher_net_sats: receipt.publisher_net_sats,
        settlement: receipt.settlement,
    })
}
