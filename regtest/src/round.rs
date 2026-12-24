use anyhow::{Context, Result, bail, ensure};
use glyphteck_delivery::recovery::Store;
use serde::{Serialize, de::DeserializeOwned};
use std::{env, fs::File, io::Read, path::Path};

fn save(path: &Path, bundle: &impl Serialize) -> Result<()> {
    let dir = path.parent().context("output dir")?;
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let mut output = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer_pretty(&mut output, bundle)?;
    output.as_file().sync_all()?;
    output.persist_noclobber(path)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    println!("public regtest blocks saved to {}", path.display());
    Ok(())
}

/// Load a public round from disk. Reject files larger than 16 MiB before decoding.
pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    const LIMIT: u64 = 16 * 1024 * 1024;
    let mut bytes = Vec::new();
    File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= LIMIT, "oversized transcript");
    serde_json::from_slice(&bytes).with_context(|| format!("decode {}", path.display()))
}

/// The CLI accepts only local public transcripts. Creation publishes the file
/// after importing its blocks and reconciling them on a fresh node.
pub fn run<T: Serialize + DeserializeOwned>(
    profile: &str,
    create: fn(&Store) -> Result<T>,
    replay: fn(&T) -> Result<()>,
) -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [cmd, file] = args.as_slice() else {
        bail!("expected <create|replay> <blocks.json>");
    };
    let path = Path::new(file);
    if cmd == "create" {
        ensure!(!path.try_exists()?, "choose a new output file");
        Store::run(profile, path, |store| {
            let transcript = create(store)?;
            replay(&transcript)?;
            save(path, &transcript)
        })?;
    } else if cmd == "replay" {
        replay(&read(path)?)?;
    } else {
        bail!("unknown command");
    }
    Ok(())
}
