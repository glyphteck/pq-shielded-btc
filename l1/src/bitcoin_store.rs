//! One account-scoped manifest. Only an explicit version conflict permits a
//! fresh mutation. An ambiguous reply requires readback of the exact bytes.
use crate::{
    bitcoin_inventory::check,
    bitcoin_read::{valid_hash, Failure, Result},
    bitcoin_transaction::hex,
    bitcoin_types::MAX_SAFE,
};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use glyphteck_effects::{Host, Machine};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::{cell::Cell, collections::BTreeMap, rc::Rc};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const DOCUMENT_LIMIT: usize = 40_000_000;
const CHUNK: usize = 400_000;
const OVERHEAD: usize = 24 + 16;
const INVALID: &str = "BITCOIN_STORE_INVALID";
const MISSING: &str = "BITCOIN_STORE_MISSING";
const SIZE: &str = "BITCOIN_STORE_SIZE";
const STALE: &str = "BITCOIN_STORE_STALE";
const PACKAGE: &str = "bitcoin/package";
fn invalid() -> Failure {
    Failure::coded(INVALID, "invalid encrypted bitcoin object")
}
fn unknown() -> Failure {
    Failure::coded(
        "BITCOIN_STORE_OUTCOME_UNKNOWN",
        "bitcoin storage mutation could not be verified",
    )
}
fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::getrandom(bytes.as_mut())
        .map_err(|_| Failure::new("bitcoin storage randomness unavailable"))?;
    Ok(bytes)
}
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen(js_name = bitcoinContentHash))]
pub fn hash(input: &[u8]) -> String {
    hex(&Sha256::digest(input))
}
fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| invalid())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Reference {
    id: String,
    read_key: String,
    write_key: String,
}
impl Drop for Reference {
    fn drop(&mut self) {
        self.read_key.zeroize();
        self.write_key.zeroize();
    }
}
impl Reference {
    /// Stable storage locator. This never returns a read or write capability.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Supply these only to the selected encrypted object transport. Reads
    /// need the read capability alone. Never log either value.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn read_key(&self) -> &str {
        &self.read_key
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn write_key(&self) -> &str {
        &self.write_key
    }

    fn id_for(application: &str, key: &str) -> String {
        let mut h = Sha256::new();
        // Fixed object format. Changing this domain would orphan persisted records.
        h.update(application.as_bytes());
        h.update(b".object.write.v1:");
        h.update(key.as_bytes());
        hex(&h.finalize())
    }
    pub fn new(read: &[u8], write: &[u8], application: &str) -> Result<Self> {
        check(
            crate::valid_application(application),
            INVALID,
            "invalid wallet application",
        )?;
        let write_key = hex(write);
        Ok(Self {
            id: Self::id_for(application, &write_key),
            read_key: hex(read),
            write_key,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blob {
    reference: Reference,
    size: usize,
    hash: String,
}
#[derive(Serialize, Deserialize)]
pub struct Document {
    chunks: Vec<Blob>,
    size: usize,
    hash: String,
}

#[derive(Deserialize)]
pub struct Record {
    version: String,
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
}

impl Record {
    /// Bytes are authenticated and decrypted by the store, never by the backend.
    pub fn new(version: String, bytes: Vec<u8>) -> Self {
        Self { version, bytes }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Command {
    Read,
    Update(Option<u64>),
    PutBlob(#[serde(with = "serde_bytes")] Vec<u8>),
    ReadBlob(Blob),
    RemoveBlob(Blob),
    PutDocument(#[serde(with = "serde_bytes")] Vec<u8>),
    ReadDocument(Document),
}

#[derive(Serialize)]
#[serde(tag = "method", rename_all = "camelCase")]
pub enum Effect {
    Read {
        reference: Reference,
    },
    Write {
        reference: Reference,
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
        version: Option<String>,
    },
    Remove {
        reference: Reference,
        version: String,
    },
    Mutate {
        #[serde(with = "serde_bytes")]
        bytes: Vec<u8>,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Reply {
    Read(Option<Record>),
    Mutated(#[serde(with = "serde_bytes")] Vec<u8>),
    Applied,
    Conflict,
    Unknown,
}
#[derive(Serialize)]
#[serde(untagged)]
pub enum Output {
    Bytes(#[serde(with = "serde_bytes")] Vec<u8>),
    Blob(Blob),
    Removed(bool),
    Document(Document),
}
type Io = Host<Effect, Reply>;
pub type Operation = Machine<Effect, Reply, Result<Output>>;

pub struct Store {
    pub(crate) application: String,
    uid: String,
    key: Zeroizing<[u8; 32]>,
    reference: Reference,
    seen: Cell<u64>,
    limit: usize,
}

struct Manifest {
    bytes: Zeroizing<Vec<u8>>,
    version: Option<String>,
    revision: u64,
}

// Leave inventory fields in their original canonical spelling. In particular,
// JS text may contain escaped unpaired UTF-16 code units and exact doubles.
#[derive(Deserialize)]
struct Header<'a> {
    version: u64,
    uid: String,
    environment: String,
    revision: u64,
    #[serde(borrow)]
    wallets: &'a RawValue,
    #[serde(borrow)]
    operations: &'a RawValue,
}

struct Account<'a> {
    uid: &'a str,
    kdf: Hkdf<Sha256>,
}

impl<'a> Account<'a> {
    fn new(master: &[u8], uid: &'a str) -> Result<Self> {
        check(
            master.len() == 32 && !uid.is_empty() && uid.trim() == uid,
            INVALID,
            "bitcoin store identity required",
        )?;
        Ok(Self {
            uid,
            kdf: Hkdf::new(Some(b"GLYPHTECK"), master),
        })
    }
    fn derive(&self, label: &str) -> Result<Zeroizing<[u8; 32]>> {
        let mut key = Zeroizing::new([0; 32]);
        self.kdf
            .expand(&encode(&(label, "prod", self.uid))?, key.as_mut())
            .map_err(|_| invalid())?;
        Ok(key)
    }
    fn reference(&self, application: &str) -> Result<Reference> {
        Reference::new(
            self.derive("bitcoin-store-read-v1")?.as_ref(),
            self.derive("bitcoin-store-write-v1")?.as_ref(),
            application,
        )
    }
}

/// The native deletion review can check for a manifest without receiving
/// the write capability, the encryption key or the encrypted inventory.
#[cfg(not(target_arch = "wasm32"))]
pub fn manifest_read(
    master: &[u8],
    uid: &str,
    application: &str,
) -> Option<(String, Zeroizing<String>)> {
    let mut reference = Account::new(master, uid)
        .ok()?
        .reference(application)
        .ok()?;
    Some((
        std::mem::take(&mut reference.id),
        Zeroizing::new(std::mem::take(&mut reference.read_key)),
    ))
}

impl Store {
    /// Open a wallet namespace backed by the caller's storage key. The fixed
    /// environment tag in the authenticated format is independent of the chain.
    pub fn new(master: &[u8], uid: &str, limit: usize, application: &str) -> Result<Rc<Self>> {
        check(limit > OVERHEAD, INVALID, "bitcoin store identity required")?;
        let account = Account::new(master, uid)?;
        Ok(Rc::new(Self {
            uid: uid.into(),
            key: account.derive("bitcoin-store-encryption-v1")?,
            reference: account.reference(application)?,
            application: application.to_owned(),
            seen: Cell::new(0),
            limit,
        }))
    }
    fn aad(&self, blob: Option<&Blob>) -> Result<Vec<u8>> {
        let scope = "bitcoin-store-v1";
        match blob {
            None => encode(&(scope, "prod", &self.uid, "manifest")),
            Some(b) => {
                let r = &b.reference;
                check(
                    b.size <= self.limit - OVERHEAD
                        && valid_hash(&b.hash)
                        && valid_hash(&r.read_key)
                        && valid_hash(&r.write_key)
                        && r.id == Reference::id_for(&self.application, &r.write_key),
                    INVALID,
                    "invalid bitcoin blob descriptor",
                )?;
                encode(&(scope, "prod", &self.uid, "blob", &r.id, b.size, &b.hash))
            }
        }
    }
    fn seal(&self, plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        check(
            plain.len() <= self.limit - OVERHEAD,
            SIZE,
            "bitcoin object exceeds supported size",
        )?;
        let nonce = random::<24>()?;
        let mut bytes = nonce.to_vec();
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        bytes.extend(
            cipher
                .encrypt(XNonce::from_slice(&*nonce), Payload { msg: plain, aad })
                .map_err(|_| invalid())?,
        );
        Ok(bytes)
    }
    fn open(&self, record: &Record, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if record.version.is_empty() || !(OVERHEAD..=self.limit).contains(&record.bytes.len()) {
            return Err(invalid());
        }
        let (nonce, msg) = record.bytes.split_at(24);
        let cipher = XChaCha20Poly1305::new((&*self.key).into());
        cipher
            .decrypt(XNonce::from_slice(nonce), Payload { msg, aad })
            .map(Zeroizing::new)
            .map_err(|_| invalid())
    }
    fn revision(&self, bytes: &[u8]) -> Result<u64> {
        serde_json::from_slice::<Header>(bytes)
            .ok()
            .filter(|v| {
                v.version == 1
                    && v.environment == "prod"
                    && v.uid == self.uid
                    && v.revision <= MAX_SAFE
                    && v.wallets.get().starts_with('{')
                    && v.operations.get().starts_with('{')
            })
            .map(|v| v.revision)
            .ok_or_else(|| Failure::coded(INVALID, "bitcoin manifest identity or shape is invalid"))
    }
    async fn read(&self, io: &Io) -> Result<Manifest> {
        let Reply::Read(stored) = io
            .call(Effect::Read {
                reference: self.reference.clone(),
            })
            .await
        else {
            return Err(unknown());
        };
        let Some(record) = stored else {
            check(
                self.seen.get() == 0,
                MISSING,
                "the authoritative bitcoin manifest is missing",
            )?;
            let bytes = format!(
                r#"{{"environment":"prod","operations":{{}},"revision":0,"uid":{},"version":1,"wallets":{{}}}}"#,
                serde_json::to_string(&self.uid).map_err(|_| invalid())?
            );
            return Ok(Manifest {
                bytes: Zeroizing::new(bytes.into_bytes()),
                revision: 0,
                version: None,
            });
        };
        let bytes = self.open(&record, &self.aad(None)?)?;
        let revision = self.revision(&bytes)?;
        check(
            revision >= 1 && revision >= self.seen.get(),
            INVALID,
            "bitcoin manifest revision moved backwards",
        )?;
        self.seen.set(revision);
        Ok(Manifest {
            bytes,
            revision,
            version: Some(record.version),
        })
    }
    async fn update(&self, io: &Io, expected: Option<u64>) -> Result<Output> {
        check(
            expected.is_none_or(|n| n <= MAX_SAFE),
            INVALID,
            "bitcoin manifest expected revision is invalid",
        )?;
        for _ in 0..8 {
            let previous = self.read(io).await?;
            check(
                expected.is_none_or(|n| n == previous.revision),
                STALE,
                "bitcoin manifest changed after review",
            )?;
            let Reply::Mutated(bytes) = io
                .call(Effect::Mutate {
                    bytes: previous.bytes.to_vec(),
                })
                .await
            else {
                return Err(invalid());
            };
            let next = Zeroizing::new(bytes);
            check(
                self.revision(&next)? == previous.revision,
                INVALID,
                "bitcoin manifest revision belongs to its store",
            )?;
            if *next == *previous.bytes {
                return Ok(Output::Bytes(next.to_vec()));
            }
            let revision = previous.revision + 1;
            check(
                revision <= MAX_SAFE,
                SIZE,
                "bitcoin manifest revision is exhausted",
            )?;
            let mut fields: BTreeMap<String, &RawValue> =
                serde_json::from_slice(&next).map_err(|_| invalid())?;
            let stamp = serde_json::value::to_raw_value(&revision).map_err(|_| invalid())?;
            fields.insert("revision".into(), &stamp);
            let candidate = Zeroizing::new(encode(&fields)?);
            let bytes = self.seal(&candidate, &self.aad(None)?)?;
            match io
                .call(Effect::Write {
                    reference: self.reference.clone(),
                    bytes,
                    version: previous.version,
                })
                .await
            {
                Reply::Applied => self.seen.set(revision),
                Reply::Conflict if expected.is_none() => continue,
                Reply::Conflict => {
                    return Err(Failure::coded(
                        STALE,
                        "bitcoin manifest changed after review",
                    ))
                }
                _ => {
                    let confirmed = self.read(io).await.map_err(|_| unknown())?;
                    if confirmed.bytes != candidate {
                        return Err(unknown());
                    }
                }
            }
            return Ok(Output::Bytes(candidate.to_vec()));
        }
        Err(Failure::coded(
            "BITCOIN_STORE_CONFLICT",
            "bitcoin manifest remains busy on another device",
        ))
    }
    async fn blob(&self, io: &Io, b: &Blob) -> Result<Option<(Zeroizing<Vec<u8>>, String)>> {
        let aad = self.aad(Some(b))?;
        let Reply::Read(record) = io
            .call(Effect::Read {
                reference: b.reference.clone(),
            })
            .await
        else {
            return Err(unknown());
        };
        let Some(record) = record else {
            return Ok(None);
        };
        let plain = self.open(&record, &aad)?;
        check(
            plain.len() == b.size && hash(&plain) == b.hash,
            INVALID,
            "bitcoin operation blob does not match its commitment",
        )?;
        Ok(Some((plain, record.version)))
    }
    async fn read_blob(&self, io: &Io, b: &Blob) -> Result<Zeroizing<Vec<u8>>> {
        self.blob(io, b)
            .await?
            .map(|(bytes, _)| bytes)
            .ok_or_else(|| Failure::coded(MISSING, "bitcoin operation blob is missing"))
    }
    async fn put_blob(&self, io: &Io, plain: &[u8]) -> Result<Blob> {
        check(
            plain.len() <= self.limit - OVERHEAD,
            SIZE,
            "bitcoin object exceeds supported size",
        )?;
        let reference = Reference::new(
            random::<32>()?.as_ref(),
            random::<32>()?.as_ref(),
            &self.application,
        )?;
        let b = Blob {
            reference,
            size: plain.len(),
            hash: hash(plain),
        };
        let bytes = self.seal(plain, &self.aad(Some(&b))?)?;
        let result = io
            .call(Effect::Write {
                reference: b.reference.clone(),
                bytes,
                version: None,
            })
            .await;
        // A failed write must never allocate a second capability.
        if let Err(e) = self.read_blob(io, &b).await {
            return Err(if matches!(result, Reply::Applied) {
                e
            } else {
                unknown()
            });
        }
        Ok(b)
    }
    async fn remove(&self, io: &Io, b: &Blob) -> Result<bool> {
        let Some((_, version)) = self.blob(io, b).await? else {
            return Ok(false);
        };
        match io
            .call(Effect::Remove {
                reference: b.reference.clone(),
                version,
            })
            .await
        {
            Reply::Applied => Ok(true),
            Reply::Conflict => Err(Failure::coded(
                "OBJECT_CONFLICT",
                "bitcoin blob changed before removal",
            )),
            _ => match io
                .call(Effect::Read {
                    reference: b.reference.clone(),
                })
                .await
            {
                Reply::Read(None) => Ok(true),
                _ => Err(unknown()),
            },
        }
    }
    async fn put_document(&self, io: &Io, bytes: &[u8]) -> Result<Document> {
        check(
            (1..=DOCUMENT_LIMIT).contains(&bytes.len()),
            PACKAGE,
            "bitcoin operation package exceeds its size bound",
        )?;
        let mut chunks = Vec::new();
        for chunk in bytes.chunks(CHUNK) {
            chunks.push(self.put_blob(io, chunk).await?);
        }
        Ok(Document {
            chunks,
            size: bytes.len(),
            hash: hash(bytes),
        })
    }
    async fn read_document(&self, io: &Io, doc: Document) -> Result<Vec<u8>> {
        check(
            (1..=DOCUMENT_LIMIT).contains(&doc.size)
                && valid_hash(&doc.hash)
                && (1..=DOCUMENT_LIMIT.div_ceil(CHUNK)).contains(&doc.chunks.len())
                && doc
                    .chunks
                    .iter()
                    .try_fold(0usize, |n, b| n.checked_add(b.size))
                    == Some(doc.size),
            PACKAGE,
            "invalid bitcoin operation package",
        )?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(doc.size));
        for b in doc.chunks {
            bytes.extend_from_slice(&self.read_blob(io, &b).await?);
        }
        check(
            hash(&bytes) == doc.hash,
            PACKAGE,
            "bitcoin operation package changed",
        )?;
        Ok(std::mem::take(&mut *bytes))
    }
    pub fn operation(self: &Rc<Self>, command: Command) -> Operation {
        let store = Rc::clone(self);
        Operation::new(move |io| async move {
            Ok(match command {
                Command::Read => Output::Bytes(std::mem::take(&mut *store.read(&io).await?.bytes)),
                Command::Update(expected) => return store.update(&io, expected).await,
                Command::PutBlob(bytes) => {
                    Output::Blob(store.put_blob(&io, &Zeroizing::new(bytes)).await?)
                }
                Command::ReadBlob(b) => {
                    Output::Bytes(std::mem::take(&mut *store.read_blob(&io, &b).await?))
                }
                Command::RemoveBlob(b) => Output::Removed(store.remove(&io, &b).await?),
                Command::PutDocument(bytes) => {
                    Output::Document(store.put_document(&io, &Zeroizing::new(bytes)).await?)
                }
                Command::ReadDocument(doc) => Output::Bytes(store.read_document(&io, doc).await?),
            })
        })
    }
}

#[cfg(target_arch = "wasm32")]
mod port {
    use super::{invalid, Effect, Operation, Output, Rc, Store, Zeroize};
    use crate::{bitcoin_js::object, bitcoin_projection::encode};
    use glyphteck_effects::Step;
    use wasm_bindgen::prelude::*;

    #[wasm_bindgen]
    pub struct BitcoinStore(Rc<Store>);

    #[wasm_bindgen]
    impl BitcoinStore {
        #[wasm_bindgen(constructor)]
        pub fn new(
            master: &mut [u8],
            uid: &str,
            limit: usize,
            application: Option<String>,
        ) -> Result<Self, JsValue> {
            let store = Store::new(
                master,
                uid,
                limit,
                application.as_deref().unwrap_or(crate::DEFAULT_APPLICATION),
            );
            master.zeroize();
            Ok(Self(store?))
        }
        pub fn start(&self, input: JsValue) -> Result<BitcoinStoreOperation, JsValue> {
            let command = serde_wasm_bindgen::from_value(input).map_err(|_| invalid())?;
            Ok(BitcoinStoreOperation(self.0.operation(command)))
        }
    }
    #[wasm_bindgen]
    pub struct BitcoinStoreOperation(Operation);
    #[wasm_bindgen]
    impl BitcoinStoreOperation {
        pub fn next(&mut self, reply: JsValue) -> Result<JsValue, JsValue> {
            let input = if reply.is_undefined() {
                None
            } else {
                Some(serde_wasm_bindgen::from_value(reply).map_err(|_| invalid())?)
            };
            match self.0.step(input).map_err(|_| invalid())? {
                Step::Request(mut effect) => {
                    let output = encode(&effect);
                    if let Effect::Mutate { bytes } = &mut effect {
                        bytes.zeroize();
                    }
                    output
                }
                Step::Done(result) => {
                    let mut value = result?;
                    let output = encode(&value);
                    if let Output::Bytes(bytes) = &mut value {
                        bytes.zeroize();
                    }
                    Ok(object([("method", "done".into()), ("value", output?)]).into())
                }
            }
        }
    }
}
