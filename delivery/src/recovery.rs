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

/// A read-only observation. Only decide() can resume an interrupted
/// operation, after checking the request again under the exclusive lock.
#[derive(Debug, PartialEq, Eq)]
pub enum SigningState {
    Unused,
    Pending,
    Signed(Vec<u8>),
}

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

    /// Protect replaceable local wallet data. The caller must select a
    /// current checkpoint independently. A cache can never replace the
    /// portable backup, a committed result or the signing decision.
    pub fn seal_cache(&self, checkpoint: &[u8], data: Zeroizing<Vec<u8>>) -> Result<Vec<u8>> {
        super::seal_bytes(&self.key, &self.cache_context(checkpoint), data)
    }

    pub fn open_cache(&self, checkpoint: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        super::open(&self.key, &self.cache_context(checkpoint), data)
            .context("wrong wallet or cache checkpoint")
    }

    fn cache_context(&self, checkpoint: &[u8]) -> Vec<u8> {
        let mut context = aad(b"glyphteck/cache/v1", &self.id);
        context.extend(checkpoint);
        context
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

    fn result_slot(&self, name: &str, request: &[u8]) -> Result<(String, Vec<u8>)> {
        component(name)?;
        let slot = format!("result-{name}");
        let mut context = aad(b"glyphteck/regtest/result/v1", &self.id);
        context.extend(Sha256::digest(request));
        context.extend(slot.as_bytes());
        Ok((slot, context))
    }

    fn load_slot<T: DeserializeOwned>(&self, slot: &str, context: &[u8]) -> Result<Option<T>> {
        let path = self.live.join(slot);
        if !path.try_exists()? {
            return Ok(None);
        }
        let data = fs::read(path)?;
        let plain = super::open(&self.key, context, &data)
            .context("saved operation does not match this request")?;
        Ok(Some(crate::local::decode(&plain)?))
    }

    /// Read a previously committed result without creating a missing entry.
    /// An absent file alone cannot establish freshness. Compare the observed
    /// progress against a separately retained receipt.
    pub fn recall<T: DeserializeOwned>(&self, name: &str, request: &[u8]) -> Result<Option<T>> {
        let (slot, context) = self.result_slot(name, request)?;
        self.load_slot(&slot, &context)
    }

    /// Retain the exact outcome of a randomized operation. A named slot belongs
    /// to just one request. These results never replace the signing decision.
    pub fn remember<T: Serialize + DeserializeOwned>(
        &self,
        name: &str,
        request: &[u8],
        create: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let (slot, context) = self.result_slot(name, request)?;
        if let Some(result) = self.load_slot(&slot, &context)? {
            return Ok(result);
        }
        let result = create()?;
        let data = Zeroizing::new(crate::local::encode(&result)?);
        let encrypted = super::seal_bytes(&self.key, &context, data)?;
        write(&self.live, &slot, &encrypted, false)?;
        Ok(result)
    }

    /// A completed decision can be republished unchanged. An interrupted
    /// signing operation must resume through decide() with the same request.
    pub fn signing_state(&self) -> Result<SigningState> {
        Self::state(&self.read()?)
    }

    /// Inspect one exact request without invoking the signer. None means
    /// this key already committed to another request, even if interrupted.
    /// Never disclose the fingerprint or bytes of the other transaction.
    pub fn signing_state_for(&self, request: &[u8]) -> Result<Option<SigningState>> {
        self.decision(&Sha256::digest(request))
    }

    fn decision(&self, intent: &[u8]) -> Result<Option<SigningState>> {
        let state = self.read()?;
        if let Some(saved) = state.get(..32)
            && saved != intent
        {
            return Ok(None);
        }
        Self::state(&state).map(Some)
    }

    fn state(state: &[u8]) -> Result<SigningState> {
        match state.len() {
            0 => Ok(SigningState::Unused),
            1..32 => bail!("invalid signing decision"),
            32 => Ok(SigningState::Pending),
            _ => Ok(SigningState::Signed(state[32..].to_vec())),
        }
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
        let intent = Sha256::digest(request);
        match self.decision(&intent)? {
            Some(SigningState::Unused) => self.save(&intent, true)?,
            Some(SigningState::Pending) => {}
            Some(SigningState::Signed(bytes)) => return Ok(bytes),
            None => bail!("this one-time key already authorized a different request"),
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

fn private_builder() -> fs::DirBuilder {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

fn private_directory(path: &Path) -> Result<()> {
    if !path.try_exists()? {
        private_builder().recursive(true).create(path)?;
        #[cfg(unix)]
        File::open(path.parent().context("directory parent")?)?.sync_all()?;
    }
    require_private(path)
}

fn require_private(path: &Path) -> Result<()> {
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

const STATE_DIR: &str = ".local/state/glyphteck-shielded-bitcoin";

fn base() -> Result<PathBuf> {
    Ok(std::env::home_dir()
        .context("home directory required for regtest creation")?
        .join(STATE_DIR))
}

// Only the local role and its random locator identify this invoice. Moving
// the intact directory must not change either the lookup or its binding.
fn invoice_location(
    profile: &str,
    id: &[u8; 32],
    directory: fn(&Path) -> Result<()>,
) -> Result<(PathBuf, Vec<u8>)> {
    component(profile)?;
    let mut home = PathBuf::from(std::env::var_os("HOME").context("missing invoice home")?);
    ensure!(home.is_absolute(), "expected an absolute invoice home");
    require_private(&home)?;
    for part in Path::new(STATE_DIR) {
        home.push(part);
        directory(&home)?;
    }
    let binding = crate::local::encode(&(profile, id))?;
    let name = format!("{profile}-{:x}", Sha256::digest(&binding));
    Ok((home.join(name), binding))
}

/// Disposable, single-host regtest storage. The device file is deliberately
/// outside the portable snapshot. The OS user controls both in this demo.
pub struct Store(PathBuf);

/// A local group prepares its packets one wallet at a time. The controller
/// waits for the whole group before reading any per-wallet response. These
/// two files carry only OS locks, never keys, messages or timing records.
pub struct Reservation {
    _pending: File,
    turn: File,
}

fn coordination_file(dir: &Path, name: &str) -> Result<File> {
    Ok(OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(name))?)
}

impl Reservation {
    pub fn run<T>(self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        self.turn.lock()?;
        work()
    }
}

impl Store {
    pub fn reserve(&self) -> Result<Reservation> {
        let root = self.0.parent().context("wallet without a round")?;
        let pending = coordination_file(root, "pending")?;
        pending.lock_shared()?;
        Ok(Reservation {
            _pending: pending,
            turn: coordination_file(root, "turn")?,
        })
    }

    /// All workers register before any work is dispatched. A crashed worker
    /// drops its reservation and still fails the caller's subsequent read.
    pub fn wait_for_group(&self) -> Result<()> {
        let pending = coordination_file(&self.0, "pending")?;
        pending.lock()?;
        Ok(())
    }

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

    /// Provision one local invoice. Never accept a caller-selected id or
    /// reopen a previous directory here. Commit the seed binding last.
    pub fn create_invoice(
        profile: &str,
        provision: impl FnOnce(&Self) -> Result<()>,
    ) -> Result<[u8; 32]> {
        let mut id = [0; 32];
        OsRng.fill_bytes(&mut id);
        let (root, binding) = invoice_location(profile, &id, private_directory)?;
        private_builder().create(&root)?;
        #[cfg(unix)]
        File::open(root.parent().context("invoice directory")?)?.sync_all()?;
        let guard = File::create_new(root.join("active"))?;
        guard.try_lock()?;
        #[cfg(unix)]
        File::open(&root)?.sync_all()?;
        let store = Self(root);
        provision(&store)?;
        store
            .existing("seed")?
            .reopen()?
            .remember("invoice-session", &binding, || Ok(()))?;
        Ok(id)
    }

    /// Reopen only a fully provisioned invoice. Even the lock must already
    /// exist. A missing profile or a renamed session cannot allocate keys.
    pub fn invoice<T>(
        profile: &str,
        id: &[u8; 32],
        operation: impl FnOnce(&Self) -> Result<T>,
    ) -> Result<T> {
        let (root, binding) = invoice_location(profile, id, require_private)?;
        require_private(&root)?;
        let lock = root.join("active");
        ensure!(lock.symlink_metadata()?.is_file(), "missing invoice lock");
        let guard = OpenOptions::new().read(true).write(true).open(lock)?;
        guard.try_lock().context("invoice busy")?;
        let store = Self(root);
        store
            .existing("seed")?
            .reopen()?
            .recall::<()>("invoice-session", &binding)?
            .context("incomplete invoice")?;
        operation(&store)
    }

    /// Hold one writer for this output for the entire run. After an interruption,
    /// the next invocation reuses the same work. Only a successful operation
    /// (including replay and durable publication of the local file) cleans up.
    pub fn run(
        profile: &str,
        output: &Path,
        operation: impl FnOnce(&Self) -> Result<()>,
    ) -> Result<()> {
        Self::session(profile, output, |store| {
            operation(store)?;
            fs::remove_dir_all(&store.0)?;
            #[cfg(unix)]
            File::open(base()?)?.sync_all()?;
            Ok(())
        })
    }

    /// Hold one writer across a step of a persistent test-network session.
    /// A funded session must retain the spending keys after a successful step.
    pub fn session<T>(
        profile: &str,
        output: &Path,
        operation: impl FnOnce(&Self) -> Result<T>,
    ) -> Result<T> {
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
            eprintln!("resuming the saved {profile} round");
        }
        operation(&Self(root))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_waits_for_every_reservation_and_serializes_work() -> Result<()> {
        let home = TempDir::new()?;
        let root = Store(home.path().to_owned());
        let first = Store(root.participant("first")?).reserve()?;
        let second = Store(root.participant("second")?).reserve()?;
        let pending = coordination_file(&root.0, "pending")?;
        let turn = coordination_file(&root.0, "turn")?;
        first.run(|| {
            assert!(turn.try_lock().is_err());
            assert!(pending.try_lock().is_err());
            Ok(())
        })?;
        assert!(pending.try_lock().is_err());
        turn.try_lock()?;
        turn.unlock()?;
        // Dropping the last worker must also release a failed job's locks.
        assert!(second.run::<()>(|| bail!("interrupted")).is_err());
        pending.try_lock()?;
        pending.unlock()?;
        root.wait_for_group()
    }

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
        assert_eq!(
            seed.reopen()?.recall::<Vec<u8>>("invoice", b"first")?,
            Some(vec![12; 19])
        );
        assert_eq!(seed.reopen()?.recall::<Vec<u8>>("absent", b"first")?, None);
        assert!(
            seed.reopen()?
                .recall::<Vec<u8>>("invoice", b"wrong")
                .is_err()
        );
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
        assert_eq!(record.signing_state()?, SigningState::Unused);
        assert_eq!(
            record.signing_state_for(b"invoice")?,
            Some(SigningState::Unused)
        );
        assert!(record.decide(b"invoice", |_| bail!("interrupted")).is_err());
        assert_eq!(backup.reopen()?.signing_state()?, SigningState::Pending);
        assert_eq!(
            record.signing_state_for(b"invoice")?,
            Some(SigningState::Pending)
        );
        assert_eq!(record.signing_state_for(b"different")?, None);
        assert!(
            backup
                .reopen()?
                .decide(b"different", |_| unreachable!())
                .is_err()
        );
        let signed = record.decide(b"invoice", |_| Ok(b"original".to_vec()))?;
        assert_eq!(
            record.signing_state_for(b"invoice")?,
            Some(SigningState::Signed(signed.clone()))
        );
        assert_eq!(record.signing_state_for(b"different")?, None);
        write(dir, "backup", &snapshot, true)?;
        assert_eq!(
            backup.reopen()?.signing_state()?,
            SigningState::Signed(signed.clone())
        );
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
