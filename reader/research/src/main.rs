//! Replay a public research round on the disconnected, modified regtest node.
use anyhow::{Result, bail, ensure};
use glyphteck_bitcoin::bitcoin_vault::{self, History, Publication};
use glyphteck_proof_research::funded::Round;
use serde::Serialize;
use std::{env, io, path::PathBuf};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultReport {
    history: History,
    pool_image: String,
    split_image: String,
    backing_sats: u64,
    change_sats: u64,
    collected_sats: u64,
    live_outputs: usize,
    vbytes: u64,
    miner_sats: u64,
    proofs: usize,
    proof_bytes: usize,
    signatures: usize,
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let (Some(file), None) = (args.next(), args.next()) else {
        bail!("usage: glyphteck-research-reader <public.json>");
    };
    let path = PathBuf::from(file);
    let round = Round::read(&path)?;
    let receipt = round.replay()?;
    let blocks = round.blocks();
    ensure!(receipt.blocks == blocks.len(), "block count mismatch");
    // The node checks proof witnesses. Only the two openings use OP_RETURN.
    let publications = receipt.publications.iter().map(|item| Publication {
        height: item.height,
        output: item.output,
        payload: &item.payload,
    });
    let history = bitcoin_vault::reconcile(blocks, receipt.tip, receipt.spends, publications)
        .map_err(anyhow::Error::msg)?;
    let report = VaultReport {
        history,
        pool_image: hex::encode(receipt.pool_image),
        split_image: hex::encode(receipt.split_image),
        backing_sats: receipt.backing_sats,
        change_sats: receipt.change_sats,
        collected_sats: receipt.collected_sats,
        live_outputs: receipt.live_outputs,
        vbytes: receipt.all.vbytes,
        miner_sats: receipt.all.fees,
        proofs: receipt.all.proofs,
        proof_bytes: receipt.all.bytes,
        signatures: receipt.all.signatures,
    };
    serde_json::to_writer_pretty(io::stdout().lock(), &report)?;
    println!();
    Ok(())
}
