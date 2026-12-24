//! Exercise the one-time decision store across actual process exits. Use a
//! randomized encrypted note for the result so this needs no coins or signer.
use anyhow::{Context, Result, bail, ensure};
use glyphteck_delivery::{
    Memo, cold_decap_key_from_seed, open_note,
    recovery::{Record, Unlock},
    seal_note,
};
use rand::{RngCore, rngs::OsRng};
use std::{
    env, fs,
    io::{self, Read, Write},
    path::Path,
    process::{self, Command, Output, Stdio},
};
use tempfile::TempDir;
use zeroize::Zeroizing;

const FIRST: &[u8] = b"disposable request one";
const SECOND: &[u8] = b"disposable request two";
const COMMITMENT: [u8; 32] = [7; 32];
const INTERRUPTED: i32 = 73;

fn worker(action: &str, backup: &Path, live: &Path) -> Result<()> {
    let mut unlock = Zeroizing::new([0; 32]);
    io::stdin().read_exact(unlock.as_mut())?;
    let record = Record::open(backup, live, unlock)?;
    match action {
        "interrupt" => {
            record.decide(FIRST, |_| process::exit(INTERRUPTED))?;
            bail!("expected the worker to stop after recording its request");
        }
        "another" => {
            let mut invoked = false;
            let attempt = record.decide(SECOND, |_| {
                invoked = true;
                bail!("unexpected second authorization")
            });
            ensure!(attempt.is_err() && !invoked);
        }
        "complete" | "resume" => {
            let bytes = record.decide(FIRST, |seed| {
                ensure!(action == "complete", "recovery attempted a new operation");
                let key = cold_decap_key_from_seed(seed.try_into()?);
                let mut blind = [0; 32];
                OsRng.fill_bytes(&mut blind);
                let note = seal_note(key.encapsulation_key(), &COMMITMENT, 42, &blind, None)?;
                Ok(note.0.to_vec())
            })?;
            let key = cold_decap_key_from_seed(record.recover()?.as_slice().try_into()?);
            let mut remaining = bytes.as_slice();
            let memo = Memo::decode(&mut remaining)?;
            ensure!(remaining.is_empty());
            let note =
                open_note(&key, &COMMITMENT, &memo).context("could not read saved result")?;
            ensure!(note.value == 42);
            io::stdout().write_all(&bytes)?;
        }
        _ => bail!("unknown recovery stage"),
    }
    Ok(())
}

fn start(action: &str, backup: &Path, live: &Path, key: &Unlock) -> Result<Output> {
    let mut child = Command::new(env::current_exe()?)
        .arg(action)
        .arg(backup)
        .arg(live)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .context("unlock pipe")?
        .write_all(key.as_slice());
    let output = child.wait_with_output()?;
    sent?;
    ensure!(
        output.status.code()
            == Some(if action == "interrupt" {
                INTERRUPTED
            } else {
                0
            }),
        "unexpected worker exit during {action}"
    );
    Ok(output)
}

fn main() -> Result<()> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    if let [action, snapshot, live] = args.as_slice() {
        return worker(
            action.to_str().context("action")?,
            snapshot.as_ref(),
            live.as_ref(),
        );
    }
    ensure!(args.is_empty(), "run without arguments");
    let portable = TempDir::new()?;
    let device = TempDir::new()?;
    let backup = portable.path().join("backup");
    let live = device.path().join("live");
    let mut seed = Zeroizing::new([0; 64]);
    OsRng.fill_bytes(seed.as_mut());
    let key = Record::create(&backup, &live, seed.as_slice())?.unlock();
    drop(seed);

    // Copy only the encrypted portable snapshot before any signing decision.
    let archive = TempDir::new()?;
    fs::copy(backup.join("backup"), archive.path().join("backup"))?;
    start("interrupt", &backup, &live, &key)?;
    start("another", archive.path(), &live, &key)?;
    let first = start("complete", archive.path(), &live, &key)?;
    portable.close()?;
    let resumed = start("resume", archive.path(), &live, &key)?;
    ensure!(!first.stdout.is_empty() && first.stdout == resumed.stdout);
    start("another", archive.path(), &live, &key)?;
    device.close()?;
    ensure!(Record::open(archive.path(), &live, key).is_err());
    println!(
        "five wallet processes   interrupted request resumed   {} identical bytes   different request and missing live store refused",
        resumed.stdout.len()
    );
    Ok(())
}
