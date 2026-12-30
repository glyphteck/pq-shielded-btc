//! Measure only the wallet side of the public, address-independent feed.
//! Use a newly generated observer with no payments in this recording.
use anyhow::{Context, Result, ensure};
use bitcoin::consensus::{deserialize, serialize};
use glyphteck_delivery::{
    local::{self, Session, encode},
    recovery::Backup,
};
use glyphteck_proof_research::independent::{Record, WalletScan, visit};
use glyphteck_regtest::{Coin, Engine, RegtestNode as Node, round};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use std::{
    env,
    path::Path,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recording {
    blocks: Vec<String>,
}

// Local measurement pipe only. The driver supplies public bytes and a
// checkpoint from its validated chain. The observer never starts a node,
// reads the block file or materializes the validator's dictionaries.
const WORKER: &str = "__observer";

#[derive(Serialize, Deserialize)]
enum Frame {
    Opening(Coin, Vec<u8>),
    Change(Option<Coin>, Vec<u8>, Vec<u8>),
    Restart(Coin),
    Finish(Coin),
}

fn observer() -> Result<()> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(seed.as_mut());
    let backup = Backup::new(seed.as_slice())?;
    drop(seed);
    let mut reader = Some(WalletScan::new(&backup)?);
    let mut elapsed = Duration::ZERO;
    local::serve(|frame| {
        let now = Instant::now();
        let current = reader.as_mut().context("finished observer")?;
        match frame {
            Frame::Opening(source, tx) => current.push(Record::Opening {
                source: &source,
                tx: &deserialize(&tx)?,
            })?,
            Frame::Change(extra, tx, paths) => current.push(Record::Transition {
                tx: &deserialize(&tx)?,
                extra: extra.as_ref(),
                paths: &borsh::from_slice(&paths)?,
            })?,
            Frame::Restart(coin) => {
                let saved = current.checkpoint(&backup, &coin)?;
                drop(reader.take());
                reader = Some(WalletScan::resume(&backup, &coin, &saved)?);
                eprintln!(
                    "{} encrypted checkpoint bytes   {:.3} ms to save and resume",
                    saved.len(),
                    now.elapsed().as_secs_f64() * 1000.0
                );
                return encode(&());
            }
            Frame::Finish(expected) => {
                let recovered = reader.take().context("missing reader")?.finish(&expected)?;
                ensure!(
                    recovered.withdrawals.is_empty()
                        && recovered.notes() == 0
                        && recovered.sats()? == 0,
                    "unexpected observer balance"
                );
                elapsed += now.elapsed();
                eprintln!(
                    "{} retained note path bytes   {:.3} ms wallet checks",
                    recovered
                        .witness
                        .as_ref()
                        .map_or(Ok(0), |view| view.path_bytes())?,
                    elapsed.as_secs_f64() * 1000.0
                );
                #[cfg(target_os = "linux")]
                if let Ok(status) = std::fs::read_to_string("/proc/self/status")
                    && let Some(peak) = status.lines().find_map(|l| l.strip_prefix("VmHWM:"))
                {
                    eprintln!("{} observer process peak resident memory", peak.trim());
                }
                return encode(&());
            }
        }
        elapsed += now.elapsed();
        encode(&())
    })
}

fn main() -> Result<()> {
    let path = env::args_os()
        .nth(1)
        .context("give a public independent recording")?;
    if path == WORKER {
        return observer();
    }
    let recording: Recording = round::read(Path::new(&path))?;
    let node = Node::import(Engine::Proof, &recording.blocks)?;
    drop(recording);
    // The last block collects a personal payout. Select output zero
    // ourselves from the preceding confirmed withdrawal. For a closed
    // pool that output is the payout spent by the collection.
    let selected = node.tip()?;
    let height = selected.0.checked_sub(1).context("missing withdrawal")?;
    let block = node.block(height)?;
    let expected = Coin::at(block.txdata.get(1).context("missing state spend")?, 0)?;
    let spent = node.block(height + 1)?;
    let last = spent.txdata.get(1).context("missing collection")?;
    let closed = last
        .input
        .first()
        .is_some_and(|i| i.previous_output == expected.point);
    ensure!(node.unspent_at(&expected, selected.1)? != closed);
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(seed.as_mut());
    let backup = Backup::new(seed.as_slice())?;
    let mut worker = Session::start(WORKER)?;
    let mut wire = 0;
    let mut incomplete = WalletScan::new(&backup)?;
    let mut wrong = WalletScan::new(&backup)?;
    let mut count = 0;
    let mut traffic = 0;
    let mut paths_total = 0;
    let mut maximum = 0;
    let coin = visit(&node, (height, block.block_hash()), |item| {
        count += 1;
        let frame = match item {
            Record::Opening { source, tx } => {
                traffic += tx.total_size();
                incomplete.push(item)?;
                wrong.push(item)?;
                Frame::Opening(source.clone(), serialize(tx))
            }
            Record::Transition { tx, extra, paths } => {
                let n = borsh::object_length(paths)?;
                paths_total += n;
                maximum = maximum.max(n);
                traffic += tx.total_size();
                if count == 2 {
                    let mut changed = paths.clone();
                    changed.positions = changed.positions.checked_add(1).context("no positions")?;
                    ensure!(
                        wrong
                            .push(Record::Transition {
                                tx,
                                extra,
                                paths: &changed
                            })
                            .is_err(),
                        "wrong path accepted"
                    );
                }
                Frame::Change(extra.cloned(), serialize(tx), borsh::to_vec(paths)?)
            }
        };
        wire += 4 + encode(&frame)?.len();
        worker.ask::<_, ()>(&frame)?;
        if let Record::Opening { tx, .. } = item {
            // The parent independently validates the opening and selects
            // output zero. The observer must finish using only the suffix.
            worker.ask::<_, ()>(&Frame::Restart(Coin::at(tx, 0)?))?;
        }
        Ok(())
    })?;
    ensure!(count > 1 && coin == expected && node.tip()? == selected);
    ensure!(
        incomplete.finish(&expected).is_err(),
        "omitted payments accepted"
    );
    ensure!(
        wrong.finish(&expected).is_err(),
        "failed scan exposed a balance"
    );
    worker.ask::<_, ()>(&Frame::Finish(expected))?;
    drop(worker);
    node.stop()?;
    println!(
        "{count} public transactions   {traffic} transaction bytes   {paths_total} update path bytes   {maximum} largest update path   {wire} framed update bytes",
    );
    Ok(())
}
