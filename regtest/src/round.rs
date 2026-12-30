use anyhow::{Context, Result, ensure};
use glyphteck_delivery::recovery::Store;
use serde::{Serialize, de::DeserializeOwned};
use std::{fs::File, io::Read, path::Path};

pub const LIMIT: u64 = 16 * 1024 * 1024;

/// Atomically publish a bounded public file without replacing an existing one.
pub fn save(path: &Path, bundle: &impl Serialize) -> Result<()> {
    let dir = path.parent().context("output dir")?;
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let mut output = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut output, bundle)?;
    ensure!(
        output.as_file().metadata()?.len() <= LIMIT,
        "round exceeds the reader’s 16 MiB limit"
    );
    output.as_file().sync_all()?;
    output.persist_noclobber(path)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Load a round or local instructions. Reject files over 16 MiB before decoding.
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let mut bytes = Vec::new();
    File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= LIMIT, "input exceeds 16 MiB");
    serde_json::from_slice(&bytes).with_context(|| format!("decode {}", path.display()))
}

/// Only save public blocks after independent import and reconciliation.
pub fn create<T: Serialize>(
    profile: &str,
    path: &Path,
    generate: impl FnOnce(&Store) -> Result<T>,
    replay: impl FnOnce(&T) -> Result<()>,
) -> Result<()> {
    ensure!(!path.try_exists()?, "choose a new output file");
    Store::run(profile, path, |store| {
        let transcript = generate(store)?;
        replay(&transcript)?;
        save(path, &transcript)?;
        println!("public regtest blocks saved to {}", path.display());
        Ok(())
    })
}
