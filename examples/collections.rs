//! Change collection timing on disconnected regtest. No new proofs or keys.
use anyhow::{Result, bail};
use pq_shielded_btc::{StockRound, trial::collections};

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [path, width] = args.as_slice() else {
        bail!("expected <recording.json> <maximum-spends-per-block>")
    };
    let timing = collections(&StockRound::read(path)?, width.parse()?)?;
    println!("{}", serde_json::to_string(&timing)?);
    Ok(())
}
