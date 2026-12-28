//! Submit a fee-sponsored parent and child on a private stock regtest.
//! No wallet state is read and no new payment proof is generated.
use anyhow::{Result, bail};
use pq_shielded_btc::{StockRound, trial::accelerate};

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [file, row, rate, limit] = args.as_slice() else {
        bail!(
            "expected <completed stock recording> <zero-based parent> <package sat/vB> <max sponsor sats>"
        );
    };
    let result = accelerate(
        &StockRound::read(file)?,
        row.parse()?,
        rate.parse()?,
        limit.parse()?,
    )?;
    println!("{}", serde_json::to_string(&result)?);
    Ok(())
}
