//! Local, owner-only storage. A portable encrypted backup never carries the
//! device's authority to reset the use of a one-time key.
use anyhow::{Context, Result, bail, ensure};
use chacha20poly1305::aead::{OsRng, rand_core::RngCore};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};
use tempfile::{NamedTempFile, TempDir};
use zeroize::Zeroizing;

const SNAPSHOT: &[u8] = b"glyphteck/backup/v1";
const STATE: &[u8] = b"glyphteck/signing-decision/v1";

/// The caller keeps this key separately from the encrypted snapshot.
pub type Unlock = Zeroizing<[u8; 32]>;

fn write(dir: &Path, name: &str, data: &[u8], replace: bool) -> Result<()> {
    let mut tmp = NamedTempFile::new_in(dir)?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    if replace {
        tmp.persist(dir.join(name))?;
    } else {
        tmp.persist_noclobber(dir.join(name))?;
    }
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn aad(tag: &[u8], id: &[u8; 32]) -> Vec<u8> {
    [tag, id].concat()
}

/// One encrypted snapshot and one independently kept, live signing record.
/// A missing or inconsistent record permits no signing, even after a restore.
pub struct Record {
    snapshot: PathBuf,
    live: PathBuf,
    id: [u8; 32],
    key: Unlock,
}

impl Record {
    /// Supply independently retained roots. Only the snapshot is portable.
    pub fn create(snapshot_root: &Path, live_root: &Path, secret: &[u8]) -> Result<Self> {
        fs::create_dir(snapshot_root)?;
        fs::create_dir(live_root)?;
        let mut key = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(key.as_mut());
        let id = Sha256::digest(secret).into();
        let snapshot =
            super::seal_bytes(&key, &aad(SNAPSHOT, &id), Zeroizing::new(secret.to_vec()))?;
        write(snapshot_root, "backup", &snapshot, false)?;
        write(live_root, "owner", &id, false)?;
        let record = Self {
            snapshot: snapshot_root.to_owned(),
            live: live_root.to_owned(),
            id,
            key,
        };
        record.save(&[], false)?;
        #[cfg(unix)]
        for dir in [snapshot_root, live_root] {
            File::open(
                dir.canonicalize()?
                    .parent()
                    .context("missing owner directory")?,
            )?
            .sync_all()?;
        }
        Ok(record)
    }

    pub fn open(snapshot_root: &Path, live_root: &Path, key: Unlock) -> Result<Self> {
        let id = fs::read(live_root.join("owner"))?
            .try_into()
            .ok()
            .context("invalid owner record")?;
        let record = Self {
            snapshot: snapshot_root.to_owned(),
            live: live_root.to_owned(),
            id,
            key,
        };
        record.read()?;
        Ok(record)
    }

    pub fn unlock(&self) -> Unlock {
        self.key.clone()
    }

    pub fn recover(&self) -> Result<Zeroizing<Vec<u8>>> {
        let raw = fs::read(self.snapshot.join("backup"))?;
        let secret = super::open(&self.key, &aad(SNAPSHOT, &self.id), &raw)
            .context("backup authentication")?;
        ensure!(
            Sha256::digest(&*secret)[..] == self.id,
            "wrong recovery record"
        );
        Ok(secret)
    }

    fn read(&self) -> Result<Zeroizing<Vec<u8>>> {
        let raw = fs::read(self.live.join("decision"))?;
        super::open(&self.key, &aad(STATE, &self.id), &raw).context("decision authentication")
    }

    fn save(&self, bytes: &[u8], replace: bool) -> Result<()> {
        let encoded = super::seal_bytes(
            &self.key,
            &aad(STATE, &self.id),
            Zeroizing::new(bytes.to_vec()),
        )?;
        write(&self.live, "decision", &encoded, replace)
    }

    /// Retain the exact outcome of a randomized operation. A named slot belongs
    /// to just one request. These results never replace the signing decision.
    pub fn remember<T: Serialize + DeserializeOwned>(
        &self,
        name: &str,
        request: &[u8],
        create: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        component(name)?;
        let slot = format!("result-{name}");
        let path = self.live.join(&slot);
        let mut context = aad(b"glyphteck/regtest/result/v1", &self.id);
        context.extend(Sha256::digest(request));
        context.extend(slot.as_bytes());
        if path.try_exists()? {
            let data = fs::read(path)?;
            let plain = super::open(&self.key, &context, &data)
                .context("saved operation does not match this request")?;
            return crate::local::decode(&plain);
        }
        let result = create()?;
        let data = Zeroizing::new(crate::local::encode(&result)?);
        let encrypted = super::seal_bytes(&self.key, &context, data)?;
        write(&self.live, &slot, &encrypted, false)?;
        Ok(result)
    }

    /// Keep an exclusive lock on a stable file across atomic replacements.
    /// Sync the intent before calling the signer and the result before release.
    /// A crash with only an intent can resume only that exact request.
    pub fn decide(
        &self,
        request: &[u8],
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.live.join("owner"))?;
        guard.lock()?;
        let state = self.read()?;
        let intent = Sha256::digest(request);
        match state.len() {
            0 => self.save(&intent, true)?,
            n if n >= 32 && state[..32] == intent[..] => {
                if n > 32 {
                    return Ok(state[32..].to_vec());
                }
            }
            _ => bail!("this one-time key already authorized a different request"),
        }
        let result = sign(&self.recover()?)?;
        ensure!(!result.is_empty(), "signer returned no transaction");
        let mut signed = intent.to_vec();
        signed.extend_from_slice(&result);
        self.save(&signed, true)?;
        Ok(result)
    }
}

/// The short delivery workload owns temporary directories. Named regtest
/// wallets are kept until the verified public result has been saved.
#[derive(Clone)]
pub struct Backup {
    record: Arc<Record>,
    _temporary: Option<Arc<[TempDir; 2]>>,
}

impl Backup {
    pub fn new(bytes: &[u8]) -> Result<Self> {
        let dirs = [TempDir::new()?, TempDir::new()?];
        let record = Record::create(
            &dirs[0].path().join("wallet"),
            &dirs[1].path().join("live"),
            bytes,
        )?;
        Ok(Self {
            record: Arc::new(record),
            _temporary: Some(dirs.into()),
        })
    }

    pub fn reopen(&self) -> Result<Record> {
        let opened = Record::open(
            &self.record.snapshot,
            &self.record.live,
            self.record.unlock(),
        )?;
        ensure!(opened.id == self.record.id, "wallet identity changed");
        Ok(opened)
    }
}

fn component(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 160
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    );
    Ok(())
}

fn private_directory(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(path)?;
        #[cfg(unix)]
        File::open(path.parent().context("directory parent")?)?.sync_all()?;
    }
    let metadata = path.symlink_metadata()?;
    ensure!(metadata.is_dir(), "expected a private directory");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "checkpoint directory must be owner-only"
        );
    }
    Ok(())
}

fn base() -> Result<PathBuf> {
    Ok(std::env::home_dir()
        .context("home directory required for regtest creation")?
        .join(".local/state/glyphteck-shielded-bitcoin"))
}

/// Disposable, single-host regtest storage. The device file is deliberately
/// outside the portable snapshot. The OS user controls both in this demo.
pub struct Store(PathBuf);

impl Store {
    pub fn participant(&self, name: &str) -> Result<PathBuf> {
        component(name)?;
        let path = self.0.join(format!("participant-{name}"));
        private_directory(&path)?;
        Ok(path)
    }

    /// A restarted wallet must find its original seed. Opening a missing
    /// participant must never silently create a new identity.
    pub fn returning(&self, name: &str) -> Result<PathBuf> {
        component(name)?;
        let path = self.0.join(format!("participant-{name}"));
        ensure!(path.join("record-seed").is_dir(), "missing wallet seed");
        private_directory(&path)?;
        Ok(path)
    }

    pub fn current_participant() -> Result<Self> {
        let path = std::env::current_dir()?;
        let relative = path
            .strip_prefix(base()?.canonicalize()?)
            .context("missing local wallet directory")?;
        ensure!(
            relative.components().count() == 2
                && relative
                    .file_name()
                    .is_some_and(|s| s.as_encoded_bytes().starts_with(b"participant-"))
        );
        private_directory(&path)?;
        Ok(Self(path))
    }

    /// Install the snapshot, unlock file and journal as a unit. Existing
    /// records are never reseeded, even when a required file is missing.
    pub fn record(
        &self,
        name: &str,
        generate: impl FnOnce() -> Result<Zeroizing<Vec<u8>>>,
    ) -> Result<Backup> {
        component(name)?;
        let dir = self.0.join(format!("record-{name}"));
        if !dir.try_exists()? {
            let stage = TempDir::new_in(&self.0)?;
            let live = stage.path().join("device");
            let r = Record::create(&stage.path().join("snapshot"), &live, &generate()?)?;
            write(&live, "unlock", r.key.as_slice(), false)?;
            fs::rename(stage.path(), &dir)?;
            #[cfg(unix)]
            File::open(&self.0)?.sync_all()?;
        }
        self.existing(name)
    }

    pub fn existing(&self, name: &str) -> Result<Backup> {
        component(name)?;
        let dir = self.0.join(format!("record-{name}"));
        let live = dir.join("device");
        let bytes = Zeroizing::new(fs::read(live.join("unlock"))?);
        let key = Zeroizing::new(bytes.as_slice().try_into()?);
        let record = Record::open(&dir.join("snapshot"), &live, key)?;
        record.recover()?;
        Ok(Backup {
            record: Arc::new(record),
            _temporary: None,
        })
    }

    pub fn remember<T: Serialize + DeserializeOwned>(
        &self,
        name: &str,
        request: &[u8],
        create: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let control = self.record("control", || {
            let mut bytes = Zeroizing::new(vec![0; 32]);
            OsRng.fill_bytes(&mut bytes);
            Ok(bytes)
        })?;
        control.reopen()?.remember(name, request, create)
    }

    /// Hold one writer for this output for the entire run. After an interruption,
    /// the next invocation reuses the same work. Only a successful operation
    /// (including replay and durable publication of the local file) cleans up.
    pub fn run(
        profile: &str,
        output: &Path,
        operation: impl FnOnce(&Self) -> Result<()>,
    ) -> Result<()> {
        component(profile)?;
        let parent = output.parent().context("output directory")?;
        let folder = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let path = folder
            .canonicalize()?
            .join(output.file_name().context("output name")?);
        let home = base()?;
        private_directory(&home)?;
        let id = Sha256::digest(path.as_os_str().as_encoded_bytes());
        let root = home.join(format!("{profile}-{id:x}"));
        let resume = root.try_exists()?;
        private_directory(&root)?;
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("active"))?;
        guard.try_lock().context("this round is already running")?;
        if resume {
            eprintln!("resuming the saved {profile} regtest round");
        }
        let store = Self(root);
        operation(&store)?;
        fs::remove_dir_all(&store.0)?;
        #[cfg(unix)]
        File::open(home)?.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_wallet_process_must_find_the_same_records() -> Result<()> {
        let home = TempDir::new()?;
        let round = Store(home.path().to_owned());
        assert!(round.returning("recipient").is_err());
        {
            let device = Store(round.participant("recipient")?);
            let seed = device.record("seed", || Ok(Zeroizing::new(vec![1; 32])))?;
            seed.reopen()?
                .remember("invoice", b"first", || Ok(vec![12u8; 19]))?;
        }
        let device = Store(round.returning("recipient")?);
        let seed = device.existing("seed")?;
        let saved: Vec<u8> = seed
            .reopen()?
            .remember("invoice", b"first", || unreachable!())?;
        assert_eq!(saved, vec![12; 19]);
        assert!(
            seed.reopen()?
                .remember::<Vec<u8>>("invoice", b"changed", || unreachable!())
                .is_err()
        );
        assert!(device.existing("coin-0").is_err());
        fs::remove_file(seed.record.live.join("unlock"))?;
        assert!(device.record("seed", || unreachable!()).is_err());
        Ok(())
    }

    #[test]
    fn restore_preserves_the_first_decision() -> Result<()> {
        let backup = Backup::new(b"disposable fixture")?;
        let record = backup.reopen()?;
        let dir = &record.snapshot;
        let snapshot = fs::read(dir.join("backup"))?;
        assert!(record.decide(b"invoice", |_| bail!("interrupted")).is_err());
        assert!(
            backup
                .reopen()?
                .decide(b"different", |_| unreachable!())
                .is_err()
        );
        let signed = record.decide(b"invoice", |_| Ok(b"original".to_vec()))?;
        write(dir, "backup", &snapshot, true)?;
        assert_eq!(
            backup.reopen()?.decide(b"invoice", |_| unreachable!())?,
            signed
        );
        assert!(
            backup
                .reopen()?
                .decide(b"different", |_| unreachable!())
                .is_err()
        );
        fs::remove_file(record.live.join("decision"))?;
        assert!(backup.reopen().is_err());
        Ok(())
    }
}
