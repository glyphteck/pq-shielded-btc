//! Public file transport for indexers and independent clients.
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{Block, Network, Txid, blockdata::constants::genesis_block, consensus::deserialize};
use pq_shielded_btc::{
    StockRound,
    index::{Checkpoint, Index},
    regtest::round,
};
use serde_json::json;
use std::{ffi::OsString, fs::File, io::Read, path::Path};

fn checkpoint(height: &str, hash: &str) -> Result<Checkpoint> {
    Ok(Checkpoint {
        height: height.parse()?,
        hash: hash.parse()?,
    })
}

fn append(index: &mut Index, through: u32, directory: &Path) -> Result<()> {
    ensure!(index.tip()?.height <= through, "end before start");
    while index.tip()?.height < through {
        let height = index.tip()?.height + 1;
        let mut bytes = Vec::new();
        File::open(directory.join(format!("{height}.bin")))?
            .take(4_000_001)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 4_000_000, "oversized block");
        let block: Block = deserialize(&bytes)?;
        index
            .append(&block)
            .with_context(|| format!("block {height}"))?;
    }
    Ok(())
}

fn read(path: &str) -> Result<Index> {
    round::read(Path::new(path))
}

fn save(index: &Index, path: &str, network: Network) -> Result<()> {
    let tip = index.tip()?;
    let verified = index.verify(network, tip)?;
    let candidates = verified.settlements().collect::<Vec<_>>();
    round::save(Path::new(path), index)?;
    println!("{}", json!({"indexedThrough":tip,"candidates":candidates}));
    Ok(())
}

pub fn run(args: &[OsString]) -> Result<()> {
    let args = args
        .iter()
        .map(|s| s.to_str().context("invalid argument"))
        .collect::<Result<Vec<_>>>()?;
    match args.as_slice() {
        ["recording", file, out] => {
            let round = StockRound::read(file)?;
            let network = Network::Regtest;
            let mut index = Index::new(
                network,
                Checkpoint {
                    height: 0,
                    hash: genesis_block(network).block_hash(),
                },
                [],
            )?;
            for block in round.blocks {
                index.append(&deserialize(&hex::decode(block)?)?)?;
            }
            save(&index, out, network)
        }
        ["build", network, height, hash, through, dir, out, ids @ ..] => {
            let network = network.parse()?;
            let watch = ids
                .iter()
                .map(|s| s.parse::<Txid>())
                .collect::<Result<Vec<_>, _>>()?;
            let mut index = Index::new(network, checkpoint(height, hash)?, watch)?;
            append(&mut index, through.parse()?, Path::new(dir))?;
            save(&index, out, network)
        }
        ["extend", file, network, height, hash, through, dir, out] => {
            let mut index = read(file)?;
            index.rewind(checkpoint(height, hash)?)?;
            append(&mut index, through.parse()?, Path::new(dir))?;
            save(&index, out, network.parse()?)
        }
        ["checkpoints", file] => {
            println!("{}", serde_json::to_string(&read(file)?.checkpoints()?)?);
            Ok(())
        }
        ["package", file, network, height, hash, id, out] => {
            let trusted = checkpoint(height, hash)?;
            let index = read(file)?.verify(network.parse()?, trusted)?;
            let package = index.payment_package(id.parse()?)?;
            round::save(Path::new(out), &package.raw())
        }
        [
            kind @ ("receipt" | "inclusion"),
            file,
            network,
            height,
            hash,
            id,
            out,
        ] => {
            let trusted = checkpoint(height, hash)?;
            let network = network.parse()?;
            let index = read(file)?;
            let id = id.parse()?;
            let receipt = if *kind == "inclusion" {
                index.inclusion(network, trusted, id)?
            } else {
                index.receipt(network, trusted, id)?
            };
            save(&receipt, out, network)
        }
        ["publications", file, network, height, hash, out, items @ ..] => {
            let trusted = checkpoint(height, hash)?;
            let network = network.parse()?;
            let chunks = items.chunks_exact(2);
            ensure!(
                !items.is_empty() && chunks.remainder().is_empty(),
                "expected pairs of parent id and availability"
            );
            let expected = chunks
                .map(|pair| {
                    let mode = serde_json::from_value(json!(pair[1]))?;
                    Ok((pair[0].parse::<Txid>()?, mode))
                })
                .collect::<Result<Vec<_>>>()?;
            let receipt = read(file)?.publications(network, trusted, &expected)?;
            save(&receipt, out, network)
        }
        [kind @ ("tx" | "payment"), file, network, height, hash, id] => {
            let trusted = checkpoint(height, hash)?;
            let index = read(file)?.verify(network.parse()?, trusted)?;
            let id = id.parse()?;
            if *kind == "tx" {
                println!("{}", serde_json::to_string_pretty(&index.inclusion(id)?)?);
            } else {
                let history = index.payment(id)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "settlement":history.settlement,"completion":history.completion,
                        "transfers":history.transfers,
                        "proofBytes":history.proof_bytes,"transcriptBytes":history.transcript_bytes,
                        "commitments":history.ledger.tree().len(),"noteRoot":hex::encode(history.ledger.tree().root()),
                        "backingSats":history.ledger.balance(),"payouts":history.payouts,
                        "publisher":history.publisher,"groups":history.groups,
                        "includedSpends":index.confirmed_spends(id)?
                    }))?
                );
            }
            Ok(())
        }
        _ => bail!(
            "expected index recording, build, extend, checkpoints, inclusion, receipt, package, publications, tx or payment. see INDEX.md"
        ),
    }
}
