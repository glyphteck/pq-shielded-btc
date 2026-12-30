//! Compare the public data a recipient needs after the sender disappears.
//! A local validating node chooses checkpoints. Shut it down before the
//! wallet reads from the public archive. No signers, keys or proof jobs.
use anyhow::{Context, Result, ensure};
use bitcoin::{Block, OutPoint, consensus::deserialize};
use pq_shielded_btc::{
    inbox::Payment,
    index::{
        Checkpoint,
        discovery::{Fetch, Point},
    },
    regtest::{Engine, RegtestNode as Node, round},
};
use serde::Deserialize;
use std::{collections::BTreeSet, env, num::NonZeroUsize, path::Path, time::Instant};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recording {
    blocks: Vec<String>,
}

fn point(node: &Node, height: u32) -> Result<Point> {
    let hash = node.header(height)?.block_hash();
    Ok(Point {
        chain: Checkpoint { height, hash },
        filter: node.basic_filter(hash)?.1,
    })
}

fn block(recording: &Recording, height: u32) -> Result<Block> {
    let index = height.checked_sub(1).context("genesis request")?;
    Ok(deserialize(&hex::decode(
        recording
            .blocks
            .get(index as usize)
            .context("missing block")?,
    )?)?)
}

fn main() -> Result<()> {
    let path = env::args_os().nth(1).context("give an inbox recording")?;
    let archive: Recording = round::read(Path::new(&path))?;
    let node = Node::import(Engine::Stock, &archive.blocks)?;
    let end = node.height()?;
    ensure!(end >= 3 && node.blocks(end)? == archive.blocks);
    let before = point(&node, 0)?;
    let received = point(&node, end - 1)?;
    let collected = point(&node, end)?;
    let frames = node.basic_frames(1, end)?;
    node.stop()?;

    // Only this public benchmark knows the closing block. The one-use
    // scripts stand in for the list stored locally when issuing addresses.
    let mut scripts = Vec::new();
    let mut expected = BTreeSet::<OutPoint>::new();
    for tx in block(&archive, end)?.txdata.iter().skip(1) {
        let [input] = tx.input.as_slice() else {
            anyhow::bail!("expected separate collections")
        };
        let script = bitcoin::Script::from_bytes(input.witness.last().context("no spend script")?);
        scripts.push(script.to_p2wsh().as_bytes()[2..].try_into()?);
        ensure!(expected.insert(input.previous_output));
    }
    ensure!(!scripts.is_empty());
    let policies = [
        Fetch::Pages(NonZeroUsize::MIN),
        Fetch::Pages(NonZeroUsize::new(16).unwrap()),
        Fetch::All,
    ];
    let prefix = &frames[..frames.len() - 1];
    let frame_bytes: usize = prefix
        .iter()
        .map(|(_, filter)| 80 + filter.content.len())
        .sum();
    println!(
        "{} headers and filters   {frame_bytes} bytes before framing",
        prefix.len()
    );
    for policy in policies {
        let mut requests = Vec::new();
        let mut bytes = 0;
        let start = Instant::now();
        let payments = Payment::discover(&scripts, before, received, prefix, policy, |c| {
            requests.push(c.height);
            bytes += archive.blocks[c.height as usize - 1].len() / 2;
            block(&archive, c.height)
        })?;
        let elapsed = start.elapsed();
        let actual = payments
            .values()
            .map(|p| p.coin().point)
            .collect::<BTreeSet<_>>();
        ensure!(
            actual == expected
                && payments
                    .values()
                    .all(|p| p.fetched_blocks == requests.len())
        );
        let unique = requests.iter().copied().collect::<BTreeSet<_>>();
        let cached: usize = unique
            .iter()
            .map(|&h| archive.blocks[h as usize - 1].len() / 2)
            .sum();
        println!(
            "{policy:?}   {} unspent   {} block reads   {bytes} bytes   {} unique blocks   {cached} bytes with a cache   {:.3} ms",
            payments.len(),
            requests.len(),
            unique.len(),
            elapsed.as_secs_f64() * 1000.0
        );
        let mut absent = Vec::new();
        let missing = Payment::discover(&[[0; 32]], before, received, prefix, policy, |c| {
            absent.push(c.height);
            block(&archive, c.height)
        })?;
        ensure!(missing.is_empty());
        if policy == Fetch::All {
            ensure!(
                absent == requests && requests.len() == 2 * prefix.len(),
                "full archive access reveals a match"
            );
        }
        let spent = Payment::discover(&scripts, before, collected, &frames, policy, |c| {
            block(&archive, c.height)
        })?;
        ensure!(spent.is_empty(), "spent payment reported as available");
    }
    // Enforce the checkpoint before querying any page. Independently
    // reject a missing funding transaction and a wrong block response.
    let policy = Fetch::Pages(NonZeroUsize::MIN);
    let mut wrong = received;
    wrong.filter = before.filter;
    let mut queried = false;
    ensure!(
        Payment::discover(&scripts, before, wrong, prefix, policy, |c| {
            queried = true;
            block(&archive, c.height)
        })
        .is_err()
            && !queried
    );
    ensure!(
        Payment::discover(&scripts, before, received, prefix, policy, |_| block(
            &archive, end
        ))
        .is_err()
    );
    ensure!(
        Payment::discover(&scripts, before, received, prefix, policy, |c| {
            ensure!(c.height != 1, "withheld funding block");
            block(&archive, c.height)
        })
        .is_err()
    );
    println!("spent, wrong-checkpoint, wrong-block and missing-source checks passed");
    Ok(())
}
