use anyhow::{Context, Result, bail, ensure};
use glyphteck_hashcover::{Bundle, create, pool};
use glyphteck_pool::Profile;
use std::{env, fs::File, io::Read, path::Path};

fn describe(bundle: &Bundle) -> Result<()> {
    let replay = bundle.replay()?;
    println!("fresh regtest replay of {} blocks", replay.blocks);
    println!("node refused a changed signature and a proof changed after signing");
    println!("indexer rejected a signed invalid proof and a duplicate payment");
    println!("one payment accepted  {}", replay.payment);
    println!(
        "{} byte envelope, {} byte proof, {} byte shrincs signature, {} vB",
        replay.envelope_bytes, replay.proof_bytes, replay.signature_bytes, replay.virtual_bytes
    );
    println!("withdrawal request    {}", replay.withdrawal);
    println!("vault payout          {}", replay.payout);
    println!(
        "development vault paid {} sats, {} shielded units remain",
        replay.withdrawn, replay.supply
    );
    Ok(())
}

fn save(path: &Path, bundle: &impl serde::Serialize) -> Result<()> {
    let mut output = tempfile::NamedTempFile::new_in(path.parent().context("output directory")?)?;
    serde_json::to_writer_pretty(&mut output, bundle)?;
    output.persist_noclobber(path)?;
    println!("public regtest blocks saved to {}", path.display());
    Ok(())
}

fn read<T: serde::de::DeserializeOwned>(path: &Path, limit: u64) -> Result<T> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit as usize, "oversized demonstration");
    Ok(serde_json::from_slice(&bytes)?)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [command, file] = args.as_slice() else {
        bail!(
            "usage: glyphteck-hashcover <create|replay|pool-create|pool-replay|sha256-pool-create|sha256-pool-replay|carrier-create|carrier-replay|sha256-carrier-create|sha256-carrier-replay> <blocks.json>"
        );
    };
    let path = Path::new(file);
    if command == "create" {
        ensure!(!path.try_exists()?, "choose a new file");
        let (bundle, wallet) = create()?;
        println!("shielded transfer built in {:.2?}", wallet.transfer_time);
        println!(
            "private scan recovered {} received and {} change after rollback",
            wallet.received, wallet.change
        );
        println!(
            "the wallet can spend the payout, {} shielded units left with the recipient",
            wallet.remaining
        );
        describe(&bundle)?;
        save(path, &bundle)?;
    } else if command == "replay" {
        describe(&read(path, 1_048_576)?)?;
    } else if command == "pool-create" {
        ensure!(!path.try_exists()?, "choose a new file");
        let bundle = pool::create(Profile::Poseidon2)?;
        bundle.replay()?;
        save(path, &bundle)?;
    } else if command == "sha256-pool-create" {
        ensure!(!path.try_exists()?, "choose a new file");
        let bundle = pool::create(Profile::Sha256)?;
        bundle.replay()?;
        save(path, &bundle)?;
    } else if command == "pool-replay" || command == "sha256-pool-replay" {
        read::<pool::Transcript>(path, 8_388_608)?.replay()?;
    } else if command == "carrier-create" {
        ensure!(!path.try_exists()?, "choose a new file");
        let bundle = pool::carrier::create(Profile::Poseidon2)?;
        bundle.replay()?;
        save(path, &bundle)?;
    } else if command == "sha256-carrier-create" {
        ensure!(!path.try_exists()?, "choose a new file");
        let bundle = pool::carrier::create(Profile::Sha256)?;
        bundle.replay()?;
        save(path, &bundle)?;
    } else if command == "carrier-replay" || command == "sha256-carrier-replay" {
        read::<pool::carrier::CarrierTranscript>(path, 8_388_608)?.replay()?;
    } else {
        bail!("unknown command");
    }
    Ok(())
}
