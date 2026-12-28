//! Run the same classical proof and encrypted outputs on two isolated stock nodes.
use anyhow::{Result, bail, ensure};
use glyphteck_hashcover::classical::{Family, Pair};
use glyphteck_regtest::round;
use std::path::Path;

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [action, protocol, n, file] = args.as_slice() else {
        bail!("expected create|replay halo2|groth16 <transfer count> <recording.json>");
    };
    let family = match protocol.as_str() {
        "halo2" => Family::Halo2,
        "groth16" => {
            eprintln!("Groth16 public test parameters. Development only, no soundness assurance.");
            Family::Groth16
        }
        _ => bail!("choose halo2 or groth16"),
    };
    let count = n.parse()?;
    let path = Path::new(file);
    let pair: Pair = match action.as_str() {
        "create" => {
            ensure!(!path.try_exists()?, "choose an unused file");
            Pair::create(family, count)?
        }
        "replay" => round::read(path)?,
        _ => bail!("expected create or replay"),
    };
    let prices = pair.replay(family, count)?;
    if action == "create" {
        round::save(path, &pair)?;
    }
    for reading in prices {
        println!("{}", serde_json::to_string(&reading)?);
    }
    Ok(())
}
