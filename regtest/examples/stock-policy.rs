//! Ask an unmodified node about the original transactions before submitting their blocks.
//! This deliberately has no dependency on either application or proof verifier.
use anyhow::{Context, Result, ensure};
use bitcoin::{Block, consensus::deserialize};
use glyphteck_regtest::{Engine, RegtestNode, round};
use serde::Deserialize;
use std::{collections::BTreeMap, env, path::Path};

#[derive(Deserialize)]
struct Transcript {
    blocks: Vec<String>,
}

fn inspect(path: &Path) -> Result<()> {
    let Transcript { blocks } = round::read(path)?;
    let count = u32::try_from(blocks.len())?;
    ensure!(count > 0);
    let node = RegtestNode::start(Engine::Stock)?;
    let mut admitted = 0;
    let mut rejected = BTreeMap::new();
    for (i, raw) in blocks.iter().enumerate() {
        let block: Block = deserialize(&hex::decode(raw)?)?;
        // Each recorded block has at most one non-coinbase spend. Its parents
        // are already confirmed, so no package or intra-block ordering is involved.
        ensure!((1..=2).contains(&block.txdata.len()) && block.txdata[0].is_coinbase());
        if let Some(tx) = block.txdata.get(1) {
            match node.policy_rejection(tx)? {
                Some(reason) => *rejected.entry(reason).or_insert(0) += 1,
                None => admitted += 1,
            }
        }
        node.submit_block(raw)
            .with_context(|| format!("block {}", i + 1))?;
    }
    ensure!(node.blocks(count)? == blocks, "unexpected chain");
    let tip = node.block(count)?.block_hash();
    println!("{}   {count} blocks accepted   tip {tip}", path.display());
    println!("mempool   {admitted} admitted   rejected {rejected:?}");
    node.stop()
}

fn main() -> Result<()> {
    let paths: Vec<_> = env::args_os().skip(1).collect();
    ensure!(!paths.is_empty(), "specify one or more public block files");
    for path in paths {
        inspect(Path::new(&path))?;
    }
    Ok(())
}
