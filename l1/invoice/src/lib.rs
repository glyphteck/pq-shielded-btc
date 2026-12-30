//! Wire terms for an authenticated stock regtest invoice. No wallet, network,
//! storage, signer, proof system or service is involved in reading a request.
use bitcoin::{
    hex::{DisplayHex, FromHex},
    secp256k1::PublicKey,
};
use ml_kem::{
    kem::{EncapsulationKey, TryKeyInit},
    MlKem768,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod amount;
pub use amount::{
    channel_total, check_collection, collection_fee, fee_share, invoice_total, pay, RATE,
};

/// The participant has a smaller transport budget than offline research rounds.
pub const MAX_PAYMENTS: usize = 8;
pub const MAX_INVOICE_BYTES: usize = 4096;
pub const STOCK_DOMAIN: &[u8] = b"glyphteck/pq-shielded-btc/v2";

pub fn hash_domain(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(STOCK_DOMAIN);
    h.update(b"/");
    h.update(tag);
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Inbox {
    pub owner: [u8; 32],
    pub deposit_sats: u64,
    pub encryption: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub inbox: Inbox,
    pub payee: PublicKey,
    pub payout: [u8; 32],
    pub payments: Vec<u64>,
}

impl Envelope {
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        postcard::to_allocvec(self).map_err(|_| "invalid invoice encoding")
    }

    pub fn id(&self) -> Result<[u8; 32], &'static str> {
        Ok(invoice_id(&self.encode()?))
    }
}

fn invoice_id(bytes: &[u8]) -> [u8; 32] {
    hash_domain(b"channel-invoice/v1", &[bytes])
}

/// Check the complete canonical invoice against the pins supplied by the
/// authenticated message. A valid public key says nothing about who owns it.
pub fn read(
    issuer: &str,
    expected_id: &str,
    invoice: &str,
) -> Result<(Envelope, u64), &'static str> {
    if issuer.len() != 66
        || expected_id.len() != 64
        || invoice.is_empty()
        || invoice.len() > 2 * MAX_INVOICE_BYTES
        || !invoice.len().is_multiple_of(2)
        || invoice.bytes().any(|b| b.is_ascii_uppercase())
    {
        return Err("invalid invoice fields");
    }
    let bytes = Vec::from_hex(invoice).map_err(|_| "invalid invoice hex")?;
    let (request, tail) =
        postcard::take_from_bytes::<Envelope>(&bytes).map_err(|_| "invalid invoice encoding")?;
    if !tail.is_empty()
        || request.encode()? != bytes
        || request.payee.serialize().to_lower_hex_string() != issuer
        || invoice_id(&bytes).to_lower_hex_string() != expected_id
        || request.inbox.deposit_sats != 0
    {
        return Err("invoice does not match the authenticated request");
    }
    let total = channel_total(&request.payments, MAX_PAYMENTS)?;
    EncapsulationKey::<MlKem768>::new_from_slice(&request.inbox.encryption)
        .map_err(|_| "invalid delivery key")?;
    Ok((request, total))
}
