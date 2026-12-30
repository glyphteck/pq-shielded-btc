//! Inspect a candidate guest without executing it or admitting it to the wallet.
use anyhow::{Context as _, Result, ensure};
use glyphteck_prover::Program;
use sha2::{Digest as _, Sha256};
use std::{env, fs};

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let path = args.next().context("expected a local guest ELF")?;
    ensure!(args.next().is_none(), "expected one file");
    let bytes = fs::read(path)?;
    let program = Program::from_elf(&bytes)?;
    println!("elf sha256 {}", hex::encode(Sha256::digest(&bytes)));
    println!("image id   {}", hex::encode(program.id()));
    Ok(())
}
