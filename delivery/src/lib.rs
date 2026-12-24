//! Payments, change, padding and attachments have the same encrypted wire format.
mod layout;
pub use layout::*;
pub mod local;
mod measurement;
pub mod mix;
pub mod recovery;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Memo(pub Box<[u8; MEMO_BYTES]>);

impl Memo {
    pub fn wire_len(&self) -> usize {
        MEMO_BYTES
    }
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.0.as_slice());
    }
    pub fn decode(bytes: &mut &[u8]) -> Result<Self> {
        let (frame, rest) = bytes
            .split_first_chunk::<MEMO_BYTES>()
            .context("short memo")?;
        *bytes = rest;
        Ok(Self(Box::new(*frame)))
    }
}

fn aad(commitment: &[u8; 32]) -> Vec<u8> {
    [b"glyphteck/shielded/memo/v2/".as_slice(), commitment].concat()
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

fn decapsulate<'a>(dk: &ColdDecapKey, body: &'a [u8]) -> Option<(&'a [u8], Zeroizing<[u8; 32]>)> {
    let (ct, frame) = body.split_first_chunk::<MLKEM768_CT_LEN>()?;
    let mut secret = dk.decapsulate(&(*ct).into());
    Some((frame, delivery_key(ct, &mut secret)))
}

pub fn seal_note(
    ek: &ColdEncapKey,
    cm: &[u8; 32],
    value: u64,
    blind: &[u8; 32],
    attachment: Option<(&str, &[u8])>,
) -> Result<Memo> {
    let (mime, payload) = attachment.unwrap_or(("", &[]));
    ensure!(
        attachment.is_none() || !mime.is_empty(),
        "missing content type"
    );
    ensure!(
        mime.len() <= MAX_CONTENT_TYPE && payload.len() <= MAX_ATTACHMENT,
        "attachment exceeds memo capacity"
    );
    let mut plain = Zeroizing::new(Vec::with_capacity(PLAINTEXT));
    plain.extend(value.to_le_bytes());
    plain.extend(blind);
    plain.push(mime.len() as u8);
    plain.extend((payload.len() as u16).to_le_bytes());
    plain.extend(mime.as_bytes());
    plain.extend(payload);
    plain.resize(PLAINTEXT, 0);
    let (mut body, key) = encapsulate(ek);
    body.extend(seal_bytes(&key, &aad(cm), plain)?);
    Ok(Memo(
        body.into_boxed_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid delivery length"))?,
    ))
}

pub fn open_note(dk: &ColdDecapKey, cm: &[u8; 32], memo: &Memo) -> Option<DecryptedData> {
    let (frame, key) = decapsulate(dk, memo.0.as_slice())?;
    let plain = open(&key, &aad(cm), frame)?;
    let (sats, rest) = plain.split_first_chunk::<8>()?;
    let (blind, rest) = rest.split_first_chunk::<32>()?;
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
