//! Canonical memo payloads for shielded note delivery.
//!
//! Three wire-tagged tiers share one proof-committed statement format:
//! - `OffChain` (1 B on-chain = 0.25 vB): out-of-band delivery (encrypted chat / relay).
//! - `Compact`  (58 B on-chain = 14.5 vB): pure SHA-256 Encrypt-then-MAC + 1-byte view tag
//!   for self-change notes and repeat contacts with an established shared secret.
//! - `XWing`    (1,121 B on-chain = 280.25 vB): full ML-KEM-768 + X25519 handshake for
//!   cold, unsolicited offline receives.
use anyhow::{Context, Result, ensure};
use orbinum_memo::layout::{FORMAT_HANDSHAKE, HANDSHAKE_LEN};
use sha2::{Digest as _, Sha256};

pub const MEMO_TAG_OFFCHAIN: u8 = 0;
pub const MEMO_TAG_COMPACT: u8 = 1;
pub const MEMO_TAG_XWING: u8 = 2;

/// Compact memo payload bytes: 1-byte view tag + 40-byte ciphertext (value || blinding)
/// + 16-byte SHA-256 MAC tag.
pub const COMPACT_MEMO_LEN: usize = 1 + 40 + 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Memo {
    /// Out-of-band delivery; note secret is verified against the on-chain commitment.
    OffChain,
    /// Pure SHA-256 view-tagged symmetric ciphertext for self-change and repeat contacts.
    Compact(Box<[u8; COMPACT_MEMO_LEN]>),
    /// Full post-quantum X-Wing (ML-KEM-768 + X25519) handshake for cold offline receives.
    XWing(Box<[u8; HANDSHAKE_LEN]>),
}

impl Memo {
    pub fn wire_len(&self) -> usize {
        match self {
            Self::OffChain => 1,
            Self::Compact(_) => 1 + COMPACT_MEMO_LEN,
            Self::XWing(_) => 1 + HANDSHAKE_LEN,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::OffChain => out.push(MEMO_TAG_OFFCHAIN),
            Self::Compact(bytes) => {
                out.push(MEMO_TAG_COMPACT);
                out.extend_from_slice(bytes.as_slice());
            }
            Self::XWing(bytes) => {
                out.push(MEMO_TAG_XWING);
                out.extend_from_slice(bytes.as_slice());
            }
        }
    }

    pub fn decode(bytes: &mut &[u8]) -> Result<Self> {
        let (&tag, rest) = bytes.split_first().context("missing memo tag")?;
        *bytes = rest;
        match tag {
            MEMO_TAG_OFFCHAIN => Ok(Self::OffChain),
            MEMO_TAG_COMPACT => {
                let (head, tail) = bytes
                    .split_first_chunk::<COMPACT_MEMO_LEN>()
                    .context("short compact memo")?;
                *bytes = tail;
                Ok(Self::Compact(Box::new(*head)))
            }
            MEMO_TAG_XWING => {
                let (head, tail) = bytes
                    .split_first_chunk::<HANDSHAKE_LEN>()
                    .context("short xwing memo")?;
                *bytes = tail;
                ensure!(head[0] == FORMAT_HANDSHAKE, "expected an encrypted note");
                Ok(Self::XWing(Box::new(*head)))
            }
            _ => anyhow::bail!("unknown memo tag {tag}"),
        }
    }
}

fn sha256_domain(label: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"glyphteck/hashcover/shielded/memo/v1/");
    h.update(label);
    for p in parts {
        h.update((p.len() as u32).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 1-byte view tag for fast scanning (rejects ~99.6% of unrelated outputs in one SHA-256).
pub fn compact_view_tag(shared_key: &[u8; 32], commitment: &[u8; 32]) -> u8 {
    sha256_domain(b"tag", &[shared_key, commitment])[0]
}

fn compact_keystream(shared_key: &[u8; 32], commitment: &[u8; 32]) -> [u8; 40] {
    let b0 = sha256_domain(b"enc0", &[shared_key, commitment]);
    let b1 = sha256_domain(b"enc1", &[shared_key, commitment]);
    let mut ks = [0u8; 40];
    ks[..32].copy_from_slice(&b0);
    ks[32..40].copy_from_slice(&b1[..8]);
    ks
}

fn compact_mac(
    shared_key: &[u8; 32],
    commitment: &[u8; 32],
    view_tag: u8,
    ct: &[u8; 40],
) -> [u8; 16] {
    let full = sha256_domain(b"mac", &[shared_key, commitment, &[view_tag], ct]);
    full[..16].try_into().unwrap()
}

/// Encrypt `(value, blinding)` under a 32-byte post-quantum symmetric key bound to the
/// unique on-chain note `commitment`. Pure FIPS 180-4 SHA-256 Encrypt-then-MAC.
pub fn seal_compact(
    shared_key: &[u8; 32],
    commitment: &[u8; 32],
    value: u64,
    blinding: &[u8; 32],
) -> Memo {
    let tag = compact_view_tag(shared_key, commitment);
    let ks = compact_keystream(shared_key, commitment);
    let mut plain = [0u8; 40];
    plain[..8].copy_from_slice(&value.to_le_bytes());
    plain[8..40].copy_from_slice(blinding);
    let mut ct = [0u8; 40];
    for i in 0..40 {
        ct[i] = plain[i] ^ ks[i];
    }
    let mac = compact_mac(shared_key, commitment, tag, &ct);
    let mut out = [0u8; COMPACT_MEMO_LEN];
    out[0] = tag;
    out[1..41].copy_from_slice(&ct);
    out[41..57].copy_from_slice(&mac);
    Memo::Compact(Box::new(out))
}

/// Fast view-tag check followed by constant-time MAC verification and decryption.
pub fn open_compact(
    shared_key: &[u8; 32],
    commitment: &[u8; 32],
    memo: &Memo,
) -> Option<(u64, [u8; 32])> {
    let Memo::Compact(bytes) = memo else {
        return None;
    };
    let expected_tag = compact_view_tag(shared_key, commitment);
    if bytes[0] != expected_tag {
        return None;
    }
    let ct: &[u8; 40] = bytes[1..41].try_into().ok()?;
    let expected_mac = compact_mac(shared_key, commitment, expected_tag, ct);
    if !ct_eq(&bytes[41..57], &expected_mac) {
        return None;
    }
    let ks = compact_keystream(shared_key, commitment);
    let mut plain = [0u8; 40];
    for i in 0..40 {
        plain[i] = ct[i] ^ ks[i];
    }
    let value = u64::from_le_bytes(plain[..8].try_into().ok()?);
    let blinding: [u8; 32] = plain[8..40].try_into().ok()?;
    Some((value, blinding))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_memo_round_trip_and_tamper_rejection() -> Result<()> {
        let key = [0x42u8; 32];
        let cm = [0x77u8; 32];
        let blinding = [0x99u8; 32];
        let memo = seal_compact(&key, &cm, 1_100_000, &blinding);
        assert_eq!(memo.wire_len(), 58);

        let mut encoded = Vec::new();
        memo.encode(&mut encoded);
        assert_eq!(encoded.len(), 58);
        let mut slice = encoded.as_slice();
        let decoded = Memo::decode(&mut slice)?;
        assert!(slice.is_empty());
        assert_eq!(decoded, memo);

        let (val, blind) = open_compact(&key, &cm, &decoded).context("open failed")?;
        assert_eq!(val, 1_100_000);
        assert_eq!(blind, blinding);

        // Wrong key or wrong commitment fails.
        assert!(open_compact(&[0x43u8; 32], &cm, &decoded).is_none());
        assert!(open_compact(&key, &[0x78u8; 32], &decoded).is_none());

        // Single-bit tamper in view tag, ciphertext, or MAC fails.
        for pos in [0, 1, 20, 40, 41, 56] {
            let Memo::Compact(mut bad) = decoded.clone() else {
                unreachable!()
            };
            bad[pos] ^= 1;
            assert!(
                open_compact(&key, &cm, &Memo::Compact(bad)).is_none(),
                "tamper at byte {pos} accepted"
            );
        }

        // Off-chain memo encodes to 1 byte.
        let mut off = Vec::new();
        Memo::OffChain.encode(&mut off);
        assert_eq!(off, vec![MEMO_TAG_OFFCHAIN]);
        let mut off_s = off.as_slice();
        assert_eq!(Memo::decode(&mut off_s)?, Memo::OffChain);
        assert!(off_s.is_empty());
        Ok(())
    }
}
