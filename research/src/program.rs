//! Local program identity and proof generation. Neither program is linked into the node.
use anyhow::{Context as _, Result, ensure};
use bitcoin::{Transaction, TxOut};
use glyphteck_binding::{Context, Hash};
use glyphteck_payments::{Payment, Request};
pub use glyphteck_prover::Program;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{env, fs, path::PathBuf, time::Instant};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Names {
    pool: String,
    split: String,
}

pub struct Images {
    pub pool: Hash,
    pub split: Hash,
}

impl Images {
    pub fn pinned() -> Result<Self> {
        let names: Names = serde_json::from_str(include_str!("../programs/images.json"))?;
        let mut pool = [0; 32];
        let mut split = [0; 32];
        hex::decode_to_slice(names.pool, &mut pool)?;
        hex::decode_to_slice(names.split, &mut split)?;
        ensure!(pool != split, "expected distinct applications");
        Ok(Self { pool, split })
    }
}

pub struct Programs {
    pub pool: Program,
    pub split: Program,
}

impl Programs {
    fn build() -> Result<Self> {
        Ok(Self {
            pool: read(
                "shielded-pool",
                "f65e96ff14455de74d2ed32c3512efd9db7428b8dccbe18d61d07bf01949de30",
            )?,
            split: read(
                "shielded-split",
                "c9e1623dc90fbadec58e2da2a8dee241f638f247e0349aab26656e408cfce8f4",
            )?,
        })
    }

    /// A successful command certifies exactly the pair the wallet would use.
    pub fn print_ids() -> Result<()> {
        let apps = Self::pinned()?;
        let names = Names {
            pool: hex::encode(apps.pool.id()),
            split: hex::encode(apps.split.id()),
        };
        println!("{}", serde_json::to_string_pretty(&names)?);
        Ok(())
    }

    pub fn pinned() -> Result<Self> {
        let images = Images::pinned()?;
        let apps = Self::build()?;
        for (name, app, expected) in [
            ("pool", &apps.pool, images.pool),
            ("split", &apps.split, images.split),
        ] {
            ensure!(
                app.id() == expected,
                "{name} image mismatch: built {}, expected {}",
                hex::encode(app.id()),
                hex::encode(expected)
            );
        }
        Ok(apps)
    }
}

// Check the complete build product as well as its executable image.
// The consensus verifier still uses the original program identifiers.
fn read(label: &str, expected: &str) -> Result<Program> {
    let dir =
        PathBuf::from(env::var_os("GLYPHTECK_PROGRAMS").context("missing program directory")?);
    let bytes = fs::read(dir.join(label))?;
    let digest = hex::encode(Sha256::digest(&bytes));
    ensure!(
        digest == expected,
        "{label} ELF mismatch: built {digest}, expected {expected}"
    );
    Program::from_elf(&bytes)
}

pub fn authorize<S: Payment>(
    program: &Program,
    tx: &mut Transaction,
    spent: &[TxOut],
    data: &[u8],
    state: S,
    secrets: S::Secrets,
) -> Result<()> {
    let path = PathBuf::from(env::var_os("GLYPHTECK_PROVER").context("missing local prover")?);
    let ctx = Context::from_spend(tx, spent, program.id(), &state.root(), data)
        .context("spend context")?;
    let event = borsh::from_slice(data)?;
    let witness = state
        .witness(&event, &secrets)
        .context("private payment paths")?;
    ensure!(
        witness.root() == state.root(),
        "wallet paths do not reconstruct the input"
    );
    let req = Request {
        ctx,
        state: witness,
        secrets,
    };
    req.check().context("wallet payment rules")?;
    let bytes = Zeroizing::new(borsh::to_vec(&req)?);
    let start = Instant::now();
    let proof = program.prove(&path, &req.ctx, &bytes)?;
    eprintln!(
        "{} cycles   {} proof bytes   {:.2}s",
        proof.cycles,
        proof.witness[3].len(),
        start.elapsed().as_secs_f64()
    );
    tx.input.last_mut().context("missing state input")?.witness = proof.witness;
    Ok(())
}
