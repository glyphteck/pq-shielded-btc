//! Replay a public development profile from complete signet blocks.
//! No signing, RPC, wallet or state writes. The caller pins the deployment
//! and a block at the end of the interval. Signet consensus and chain
//! selection are the responsibility of the source of that checkpoint.
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Block, BlockHash, Network,
    consensus::{Params, deserialize},
};
use sb_core::{
    address::Network as ProfileNetwork,
    event::{EventKind, txid_hex},
};
use sb_indexer::{BlockId, Deployment, Indexer, ReplayState, Setup, chain::check_block};
use serde_json::json;
use std::{fs::File, io::Read, path::Path};

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [profile, directory, height, hash] = args.as_slice() else {
        bail!(
            "expected <signet profile.json> <block directory> <checkpoint height> <checkpoint hash>"
        )
    };
    let through: u32 = height.parse()?;
    let expected: BlockHash = hash.parse()?;
    let deployment = Deployment::load(Path::new(profile))?;
    let first = deployment.activation_height;
    ensure!(
        deployment.network == ProfileNetwork::Signet
            && matches!(&deployment.setup, Setup::InsecureSeed { .. })
            && deployment.swap.is_none()
            && deployment.batch.is_none()
            && first <= through,
        "expected an active base signet development profile"
    );
    eprintln!("development verifier with a public test setup. no soundness or custody guarantee.");
    let params = Params::new(Network::Signet);
    let mut blocks = Vec::new();
    let mut previous = None;
    // Read only the headers on the first pass. Do not invoke the proof
    // library until the full header path reaches the caller's checkpoint.
    for height in first..=through {
        let path = Path::new(directory).join(format!("{height}.bin"));
        let mut bytes = [0u8; 80];
        File::open(&path)?.read_exact(&mut bytes)?;
        let header: bitcoin::block::Header = deserialize(&bytes)?;
        ensure!(header.target() <= params.max_attainable_target);
        let hash = header.validate_pow(header.target())?;
        ensure!(
            previous.is_none_or(|p| header.prev_blockhash == p),
            "broken header path at {height}"
        );
        blocks.push((BlockId { height, hash }, path));
        previous = Some(hash);
    }
    ensure!(previous == Some(expected), "wrong signet checkpoint");
    let verifier = deployment.verifier(Path::new("."))?;
    let mut index = Indexer::new(deployment, verifier, ReplayState::new());
    index.bind_state(false)?;
    let mut rejected = 0;
    let mut events = vec![];
    for (id, path) in blocks {
        let mut bytes = Vec::new();
        File::open(path)?.take(4_000_001).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 4_000_000, "oversized block");
        let block: Block = deserialize(&bytes)?;
        check_block(&id.hash, &block)?;
        let start = index.state.events.len();
        let report = index.replay_block(id, &block);
        rejected += report.rejected;
        let accepted = &index.state.events[start..];
        ensure!(report.accepted == accepted.len());
        for e in accepted {
            let tx = block
                .txdata
                .get(e.tx_index as usize)
                .context("missing event")?;
            let txid = txid_hex(&e.txid);
            ensure!(tx.compute_txid().to_string() == txid);
            let kind = match e.kind {
                EventKind::Mint => "mint",
                EventKind::Transfer => "transfer",
                EventKind::Burn => "burn",
                EventKind::Swap => "swap",
            };
            events.push(json!({
                "txid": txid, "height": e.height, "position": e.tx_index,
                "kind": kind, "envelope_bytes": e.raw.len(), "vbytes": tx.vsize(),
                "public_sats": e.v_pub, "output_slots": e.outputs.len()
            }));
        }
    }
    ensure!(index.state.last_height() == Some(through));
    let backing = index.state.backing(through);
    println!(
        "{}",
        json!({
            "through": through, "hash": expected.to_string(), "events": events,
            "supply_sats": backing.supply, "halt": backing.halt(), "rejected": rejected,
            "public_test_setup": true
        })
    );
    Ok(())
}
