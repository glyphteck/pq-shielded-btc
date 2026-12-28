//! Cross-check a local script scan against a stock regtest block-filter
//! index and the complete public recording. The selected output number
//! belongs to the public joint settlement. No address or key is required.
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Network, OutPoint, ScriptBuf, Txid,
    bip158::{BlockFilter, Error, FilterHeader},
    consensus::serialize,
    hashes::Hash as _,
};
use pq_shielded_btc::{
    StockRound,
    index::{
        Checkpoint, Index,
        discovery::{Fetch, History, Point},
    },
    regtest::{Engine, RegtestNode},
};
use std::{collections::BTreeMap, num::NonZeroUsize};

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [file, slot] = args.as_slice() else {
        bail!("expected <recording.json> <payout-index>")
    };
    let slot = slot.parse::<u32>()?;
    let round = StockRound::read(file)?;
    let node = RegtestNode::import(Engine::Stock, &round.blocks)?;
    let network = Network::Regtest;
    let mut chain = vec![];
    let mut filters = vec![];
    let mut outputs: BTreeMap<OutPoint, ScriptBuf> = BTreeMap::new();
    let mut spent = BTreeMap::<OutPoint, Txid>::new();
    let mut filter_tip = FilterHeader::all_zeros();
    for height in 0..=node.height()? {
        let block = node.block(height)?;
        let hash = block.block_hash();
        for tx in &block.txdata {
            let id = tx.compute_txid();
            for (n, out) in tx.output.iter().enumerate() {
                outputs.insert(
                    OutPoint {
                        txid: id,
                        vout: u32::try_from(n)?,
                    },
                    out.script_pubkey.clone(),
                );
            }
            if !tx.is_coinbase() {
                for input in &tx.input {
                    spent.insert(input.previous_output, id);
                }
            }
        }
        let local = BlockFilter::new_script_filter(&block, |p| {
            outputs.get(p).cloned().ok_or(Error::UtxoMissing(*p))
        })?;
        let (core, header) = node.basic_filter(hash)?;
        filter_tip = local.filter_header(&filter_tip);
        ensure!(
            local == core && header == filter_tip,
            "filter disagreement at {height}"
        );
        chain.push(Point {
            chain: Checkpoint { height, hash },
            filter: filter_tip,
        });
        if height > 0 {
            filters.push((block.header, core));
        }
    }
    let start = chain[0];
    let tip = *chain.last().context("empty chain")?;
    let mut index = Index::new(network, start.chain, [])?;
    for point in &chain[1..] {
        index.append(&node.block(point.chain.height)?)?;
    }
    let complete = index.verify(network, tip.chain)?;
    let ids = complete.settlements().collect::<Vec<_>>();
    let [id] = ids.as_slice() else {
        bail!("expected one joint settlement")
    };
    complete.payment(*id)?;
    let expected = OutPoint {
        txid: *id,
        vout: slot,
    };
    let script = outputs.get(&expected).context("missing payout")?;
    ensure!(script.is_p2wsh(), "select a P2WSH payout");
    let open = || History::new(network, start, [script.clone()]);
    let mut history = open()?;
    let narrow = Fetch::Pages(NonZeroUsize::MIN);
    let wrong = Point {
        filter: start.filter,
        ..tip
    };
    ensure!(history.scan(wrong, &filters, narrow).is_err());
    let wrong = Point {
        chain: Checkpoint {
            hash: start.chain.hash,
            ..tip.chain
        },
        ..tip
    };
    ensure!(history.scan(wrong, &filters, narrow).is_err());
    ensure!(
        history
            .scan(tip, &filters, narrow)?
            .read(|_| node.block(0))
            .is_err()
    );
    let total: usize = round.blocks.iter().map(|hex| hex.len() / 2).sum();
    let filter_bytes: usize = filters.iter().map(|(_, f)| f.content.len()).sum();
    println!(
        "{} blocks {total} bytes, {} header bytes, {filter_bytes} raw filter bytes",
        filters.len(),
        80 * filters.len()
    );
    let mut empty = History::new(
        network,
        start,
        [ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::all_zeros())],
    )?;
    let control = empty.scan(tip, &filters, Fetch::All)?;
    ensure!(
        control
            .requests()
            .eq(history.scan(tip, &filters, Fetch::All)?.requests())
    );
    println!("whole interval requests are identical for a receiving and an unrelated script");
    for mode in [
        narrow,
        Fetch::Pages(NonZeroUsize::new(8).unwrap()),
        Fetch::Pages(NonZeroUsize::new(16).unwrap()),
        Fetch::All,
    ] {
        let mut matches = open()?;
        let scan = matches.scan(tip, &filters, mode)?;
        let requested = scan.requests().len();
        let mut bytes = 0;
        scan.read(|cp| {
            let block = node.block(cp.height)?;
            bytes += serialize(&block).len();
            Ok(block)
        })?;
        ensure!(matches.outputs().len() == 1 && matches.outputs().contains_key(&expected));
        ensure!(matches.spends().get(&expected) == spent.get(&expected));
        let found = matches.index().verify(network, tip.chain)?;
        ensure!(found.transaction(*id)? == complete.transaction(*id)?);
        if let Some(&sweep) = spent.get(&expected) {
            ensure!(found.transaction(sweep)? == complete.transaction(sweep)?);
        }
        println!(
            "{mode:?} fetched {requested} blocks {bytes} bytes, {} total with filters and headers",
            bytes + filter_bytes + 80 * filters.len()
        );
    }
    // Simulate a restart across the payment and its later collection.
    // The encrypted record stays local. No script goes to the block server.
    let height = complete.inclusion(*id)?.height as usize;
    let middle = chain[height];
    history
        .scan(middle, &filters[..height], narrow)?
        .read(|p| node.block(p.height))?;
    let backup = pq_shielded_btc::memo::recovery::Backup::new(&history.export_secret()?)?;
    drop(history);
    let mut saved = History::restore(&backup, network, start, middle, [script.clone()])?;
    let tail = saved.scan(tip, &filters[height..], narrow)?;
    let count = tail.requests().len();
    ensure!(tail.requests().all(|p| p.height > middle.chain.height));
    tail.read(|p| node.block(p.height))?;
    ensure!(saved.spends().get(&expected) == spent.get(&expected));
    let prior = saved.rewind(middle)?;
    ensure!(
        prior.spends().is_empty()
            && prior.outputs().len() == 1
            && prior.outputs().contains_key(&expected)
    );
    println!(
        "resumed at {height}, fetched {count} new candidate blocks, restored the earlier payout view"
    );
    node.stop()
}
