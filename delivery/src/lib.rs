//! Each round uses one delivery width for payments, change and padding.
mod layout;
pub use layout::*;
mod allocation;
pub mod change;
pub use allocation::NoteBudget;
pub mod local;
mod measurement;
pub mod mix;
pub mod recovery;
pub mod tracking;

use anyhow::{Context, Result, ensure};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{AeadCore, AeadInPlace, OsRng},
};
use hkdf::Hkdf;
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, KeyExport, TryKeyInit},
};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

pub type ColdDecapKey = DecapsulationKey<MlKem768>;
pub type ColdEncapKey = EncapsulationKey<MlKem768>;

/// decrypted attachment and note opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedData {
    pub value: u64,
    pub blinding: [u8; 32],
    pub content_type: String,
    pub payload: Vec<u8>,
}

/// Positive incoming history, including change and notes later spent. This
/// contains sensitive plaintext. A viewing key cannot compute spend markers.
pub struct ReceivedNote {
    pub position: u64,
    pub commitment: [u8; 32],
    pub opening: DecryptedData,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Memo(pub Box<[u8]>);

/// All notes in a payment set share a size, including change and padding.
/// A compact opening contains only the value and blinding. The larger
/// representation reserves attachment space even for an empty message.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NoteSize {
    Payment,
    Attachment,
    /// One recipient and one positive change output. Both slots are required.
    PaymentChange,
}

impl NoteSize {
    pub const fn bytes(self) -> usize {
        match self {
            Self::Payment => MLKEM768_CT_LEN + NONCE + OPENING + MAC,
            Self::Attachment => MEMO_BYTES,
            Self::PaymentChange => change::SLOT,
        }
    }

    fn aad(self, commitment: &[u8; 32]) -> Vec<u8> {
        let domain: &[u8] = match self {
            Self::Payment => b"glyphteck/shielded/opening/v1/",
            Self::Attachment => b"glyphteck/shielded/memo/v2/",
            Self::PaymentChange => b"glyphteck/shielded/payment-change/v1/",
        };
        [domain, commitment].concat()
    }

    pub fn from_bytes(n: usize) -> Result<Self> {
        [Self::Payment, Self::Attachment, Self::PaymentChange]
            .into_iter()
            .find(|size| size.bytes() == n)
            .context("unsupported delivery size")
    }
}

impl Memo {
    pub fn wire_len(&self) -> usize {
        self.0.len()
    }
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0)
    }
    /// The fixed-size delivery used by the research guest and measurement.
    pub fn decode(bytes: &mut &[u8]) -> Result<Self> {
        Self::read(bytes, NoteSize::Attachment)
    }
    pub fn read(bytes: &mut &[u8], size: NoteSize) -> Result<Self> {
        let (frame, rest) = bytes.split_at_checked(size.bytes()).context("short memo")?;
        *bytes = rest;
        Ok(Self(frame.into()))
    }
}

fn seal_bytes(key: &[u8; 32], context: &[u8], mut plain: Zeroizing<Vec<u8>>) -> Result<Vec<u8>> {
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    XChaCha20Poly1305::new(key.into())
        .encrypt_in_place(&nonce, context, &mut *plain)
        .map_err(|_| anyhow::anyhow!("authenticated encryption failed"))?;
    Ok([&nonce[..], &plain[..]].concat())
}

fn open(key: &[u8; 32], context: &[u8], frame: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (nonce, ciphertext) = frame.split_first_chunk::<NONCE>()?;
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    XChaCha20Poly1305::new(key.into())
        .decrypt_in_place(nonce.into(), context, &mut *plain)
        .ok()?;
    Some(plain)
}

pub const PUBLIC_KEY_BYTES: usize = 1184;

pub fn public_key(ek: &ColdEncapKey) -> Vec<u8> {
    ek.to_bytes().to_vec()
}
pub fn parse_public_key(pk: &[u8]) -> Result<ColdEncapKey> {
    ColdEncapKey::new_from_slice(pk).map_err(|_| anyhow::anyhow!("invalid delivery key"))
}

pub fn cold_decap_key_from_seed(seed: [u8; 64]) -> ColdDecapKey {
    ColdDecapKey::from_seed(seed.into())
}

fn delivery_key(ciphertext: &[u8], secret: &mut [u8]) -> Zeroizing<[u8; 32]> {
    let kdf = Hkdf::<Sha256>::new(Some(ciphertext), secret);
    secret.zeroize();
    let mut key = Zeroizing::new([0; 32]);
    kdf.expand(b"glyphteck/shielded/memo/v2/ml-kem-768", key.as_mut())
        .expect("32-byte HKDF output");
    key
}

fn encapsulate(ek: &ColdEncapKey) -> (Vec<u8>, Zeroizing<[u8; 32]>) {
    let (ct, mut secret) = ek.encapsulate();
    let key = delivery_key(&ct, &mut secret);
    (ct.to_vec(), key)
}

fn incoming_key(dk: &ColdDecapKey, ct: &[u8; MLKEM768_CT_LEN]) -> Zeroizing<[u8; 32]> {
    let mut secret = dk.decapsulate(&(*ct).into());
    delivery_key(ct, &mut secret)
}

fn decapsulate<'a>(dk: &ColdDecapKey, body: &'a [u8]) -> Option<(&'a [u8], Zeroizing<[u8; 32]>)> {
    let (ct, frame) = body.split_first_chunk::<MLKEM768_CT_LEN>()?;
    Some((frame, incoming_key(dk, ct)))
}

/// Protect an off-chain delivery for a particular invoice. Anyone with the
/// public key can seal a message. Verify the signed contents after opening.
pub fn seal_parcel(
    ek: &ColdEncapKey,
    invoice: &[u8; 32],
    plain: Zeroizing<Vec<u8>>,
) -> Result<Vec<u8>> {
    let (mut body, key) = encapsulate(ek);
    body.extend(seal_bytes(&key, &parcel_context(invoice), plain)?);
    Ok(body)
}

pub fn open_parcel(
    dk: &ColdDecapKey,
    invoice: &[u8; 32],
    body: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let (frame, key) = decapsulate(dk, body)?;
    open(&key, &parcel_context(invoice), frame)
}

fn parcel_context(invoice: &[u8; 32]) -> Vec<u8> {
    [b"glyphteck/shielded/parcel/v1\0".as_slice(), invoice].concat()
}

pub fn seal_note(
    ek: &ColdEncapKey,
    cm: &[u8; 32],
    value: u64,
    blind: &[u8; 32],
    attachment: Option<(&str, &[u8])>,
) -> Result<Memo> {
    NoteSize::Attachment.seal(ek, cm, value, blind, attachment)
}

impl NoteSize {
    pub fn seal(
        self,
        ek: &ColdEncapKey,
        cm: &[u8; 32],
        value: u64,
        blind: &[u8; 32],
        attachment: Option<(&str, &[u8])>,
    ) -> Result<Memo> {
        let capacity = if self == Self::Attachment {
            PLAINTEXT
        } else {
            OPENING
        };
        let mut plain = Zeroizing::new(Vec::with_capacity(capacity));
        plain.extend(value.to_le_bytes());
        plain.extend(blind);
        match self {
            Self::PaymentChange => anyhow::bail!("seal both payment and change together"),
            Self::Payment => ensure!(
                attachment.is_none(),
                "payment opening has no attachment space"
            ),
            Self::Attachment => {
                let (mime, payload) = attachment.unwrap_or(("", &[]));
                ensure!(
                    attachment.is_none() || !mime.is_empty(),
                    "missing content type"
                );
                ensure!(
                    mime.len() <= MAX_CONTENT_TYPE && payload.len() <= MAX_ATTACHMENT,
                    "attachment exceeds memo capacity"
                );
                plain.push(mime.len() as u8);
                plain.extend((payload.len() as u16).to_le_bytes());
                plain.extend(mime.as_bytes());
                plain.extend(payload);
                plain.resize(PLAINTEXT, 0);
            }
        }
        let (mut body, key) = encapsulate(ek);
        body.extend(seal_bytes(&key, &self.aad(cm), plain)?);
        ensure!(body.len() == self.bytes(), "invalid delivery length");
        Ok(Memo(body.into_boxed_slice()))
    }
}

pub fn open_note(dk: &ColdDecapKey, cm: &[u8; 32], memo: &Memo) -> Option<DecryptedData> {
    let size = NoteSize::from_bytes(memo.wire_len()).ok()?;
    let (frame, key) = decapsulate(dk, &memo.0)?;
    let plain = open(&key, &size.aad(cm), frame)?;
    decode_opening(size, &plain)
}

fn decode_opening(size: NoteSize, plain: &[u8]) -> Option<DecryptedData> {
    let (sats, rest) = plain.split_first_chunk::<8>()?;
    let (blind, rest) = rest.split_first_chunk::<32>()?;
    if size != NoteSize::Attachment {
        return rest.is_empty().then(|| DecryptedData {
            value: u64::from_le_bytes(*sats),
            blinding: *blind,
            content_type: String::new(),
            payload: vec![],
        });
    }
    let (&mime_len, rest) = rest.split_first()?;
    let (len, rest) = rest.split_first_chunk::<2>()?;
    let len = u16::from_le_bytes(*len) as usize;
    let (mime, rest) = rest.split_at_checked(mime_len as usize)?;
    let (payload, pad) = rest.split_at_checked(len)?;
    if len > MAX_ATTACHMENT || (mime.is_empty() && len != 0) || pad.iter().any(|&b| b != 0) {
        return None;
    }
    Some(DecryptedData {
        value: u64::from_le_bytes(*sats),
        blinding: *blind,
        content_type: std::str::from_utf8(mime).ok()?.to_owned(),
        payload: payload.to_vec(),
    })
}
