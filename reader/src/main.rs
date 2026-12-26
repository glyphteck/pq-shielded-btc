//! Verify exactly one public history. No caller-specified RPC, signing or live chain.
use anyhow::{Result, bail};
use std::{env, io, path::Path};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let (Some(file), None) = (args.next(), args.next()) else {
        bail!("usage: glyphteck-bitcoin-reader <public.json>");
    };
    let report = glyphteck_bitcoin_reader::replay(Path::new(&file))?;
    serde_json::to_writer_pretty(io::stdout().lock(), &report)?;
    Ok(())
}
