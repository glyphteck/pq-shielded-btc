//! Export a verified public round as JSON for another implementation to compare.
//! Node progress stays on stderr. No signing or private wallet data is involved.
use anyhow::{Result, bail};
use pq_shielded_btc::{Settlement, StockRound};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{env, io};

#[derive(Serialize)]
struct DataOutput {
    height: u32,
    txid: String,
    vout: u32,
    payload_bytes: usize,
    payload_sha256: String,
}

#[derive(Serialize)]
struct Report {
    blocks: usize,
    tip: String,
    note_root: String,
    commitments: u32,
    backing_sats: u64,
    backing_outputs: usize,
    live_sats: u64,
    live_outputs: usize,
    spends: usize,
    vbytes: usize,
    miner_sats: u64,
    publisher_net_sats: u64,
    settlement: Settlement,
    publications: Vec<DataOutput>,
}

fn main() -> Result<()> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    let [file] = args.as_slice() else {
        bail!("expected a public block file");
    };
    let transcript = StockRound::read(file)?;
    let receipt = transcript.replay()?;
    let report = Report {
        blocks: transcript.blocks.len(),
        tip: receipt.tip.to_string(),
        note_root: hex::encode(receipt.note_root),
        commitments: receipt.commitments,
        backing_sats: receipt.backing_sats,
        backing_outputs: receipt.backing_outputs,
        live_sats: receipt.live_sats,
        live_outputs: receipt.live_outputs,
        spends: receipt.spends,
        vbytes: receipt.vbytes,
        miner_sats: receipt.miner_sats,
        publisher_net_sats: receipt.publisher_net_sats,
        settlement: receipt.settlement,
        publications: receipt
            .publications
            .iter()
            .map(|entry| DataOutput {
                height: entry.height,
                txid: entry.output.txid.to_string(),
                vout: entry.output.vout,
                payload_bytes: entry.payload.len(),
                payload_sha256: hex::encode(Sha256::digest(&entry.payload)),
            })
            .collect(),
    };
    serde_json::to_writer_pretty(io::stdout().lock(), &report)?;
    Ok(())
}
