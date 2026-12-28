//! Reviewed BIP341 transactions. The same template sizes, signs and checks the wire.
use crate::bitcoin_data::decode_hex;
use crate::bitcoin_inventory::text;
use crate::bitcoin_machine::Host;
use crate::bitcoin_read::{Failure, Result};
use crate::bitcoin_types::Outpoint;
use crate::bitcoin_wire::spending_transaction;
use k256::schnorr::{Signature, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const MAX_WEIGHT: usize = 400_000;
pub const MAX_SATS: u64 = 2_100_000_000_000_000;
pub fn require(ok: bool, msg: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Failure::new(msg))
    }
}
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}
pub fn bytes(v: &Value, max: usize, msg: &'static str) -> Result<Vec<u8>> {
    hex_bytes(text(v), max, msg)
}
fn hex_bytes(s: &str, max: usize, msg: &'static str) -> Result<Vec<u8>> {
    require(
        s.len() <= max * 2 && !s.bytes().any(|b| b.is_ascii_uppercase()),
        msg,
    )?;
    decode_hex(s.as_bytes())
        .map(|v| v.to_vec())
        .map_err(|_| Failure::new(msg))
}
pub fn compact(n: usize) -> Vec<u8> {
    match n {
        0..=252 => vec![n as u8],
        253..=65535 => [&[253][..], &(n as u16).to_le_bytes()].concat(),
        _ => [&[254][..], &(n as u32).to_le_bytes()].concat(),
    }
}
fn field(data: &[u8]) -> Vec<u8> {
    [compact(data.len()), data.to_vec()].concat()
}
fn tagged(tag: &[u8], data: &[u8]) -> Vec<u8> {
    let prefix = Sha256::digest(tag);
    Sha256::new()
        .chain_update(prefix)
        .chain_update(prefix)
        .chain_update(data)
        .finalize()
        .to_vec()
}
/// BIP341 lifts the internal x-coordinate to the even point before the tweak.
pub fn tweak(internal: &[u8], root: &[u8]) -> Option<k256::Scalar> {
    use k256::elliptic_curve::PrimeField;
    let digest: [u8; 32] = tagged(b"TapTweak", &[internal, root].concat())
        .try_into()
        .ok()?;
    k256::Scalar::from_repr(digest.into()).into()
}
pub fn output_key(internal: &[u8], root: &[u8]) -> Result<(u8, String)> {
    use k256::{elliptic_curve::sec1::ToSec1Point, ProjectivePoint, PublicKey};
    let invalid = || Failure::new("invalid bitcoin taproot output key");
    let point = PublicKey::from_sec1_bytes(&[&[2], internal].concat()).map_err(|_| invalid())?;
    let q = point.to_projective()
        + ProjectivePoint::GENERATOR * tweak(internal, root).ok_or_else(invalid)?;
    let output = PublicKey::from_affine(q.to_affine())
        .map_err(|_| invalid())?
        .to_sec1_point(true);
    Ok((
        output.as_bytes()[0] & 1,
        format!("5120{}", hex(&output.as_bytes()[1..])),
    ))
}
fn leaf_hash(script: &[u8]) -> Vec<u8> {
    let mut leaf = vec![0xc0];
    leaf.extend(field(script));
    tagged(b"TapLeaf", &leaf)
}
pub fn script_commit(script: &[u8]) -> Result<(String, Vec<u8>)> {
    use k256::{elliptic_curve::sec1::ToSec1Point, AffinePoint};
    let nums = Sha256::digest(AffinePoint::GENERATOR.to_sec1_point(false).as_bytes());
    let (parity, script_pubkey) = output_key(&nums, &leaf_hash(script))?;
    let mut control = vec![0xc0 | parity];
    control.extend(nums);
    Ok((script_pubkey, control))
}
pub fn weight(input_count: usize, output_scripts: &[usize], witness_bytes: usize) -> usize {
    let base = 8
        + compact(input_count).len()
        + 41 * input_count
        + compact(output_scripts.len()).len()
        + output_scripts
            .iter()
            .map(|&n| 8 + compact(n).len() + n)
            .sum::<usize>();
    4 * base + 2 + witness_bytes
}
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedTx {
    pub txid: String,
    pub hex: String,
}
pub(crate) struct Template {
    prevouts: Vec<Vec<u8>>,
    scripts: Vec<Vec<u8>>,
    amounts: Vec<u64>,
    outputs: Vec<Vec<u8>>,
    sequence: [u8; 4],
    pub leaf: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
}
impl Template {
    pub fn new<'a>(
        inputs: impl IntoIterator<Item = (&'a Outpoint, &'a str, u64)>,
        outputs: impl IntoIterator<Item = (u64, &'a str)>,
        leaf: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    ) -> Result<Self> {
        let mut tx = Self {
            prevouts: Vec::new(),
            scripts: Vec::new(),
            amounts: Vec::new(),
            outputs: Vec::new(),
            sequence: if leaf.is_some() {
                u32::MAX
            } else {
                0xffff_fffd
            }
            .to_le_bytes(),
            leaf,
        };
        for (point, script, amount) in inputs {
            let mut outpoint = hex_bytes(&point.txid, 32, "invalid bitcoin input source")?;
            outpoint.reverse();
            outpoint.extend(point.output_index.to_le_bytes());
            tx.prevouts.push(outpoint);
            tx.scripts
                .push(hex_bytes(script, 34, "invalid bitcoin input source")?);
            tx.amounts.push(amount);
        }
        for (amount, script) in outputs {
            let mut encoded = amount.to_le_bytes().to_vec();
            encoded.extend(field(&hex_bytes(
                script,
                100,
                "invalid bitcoin output script",
            )?));
            tx.outputs.push(encoded);
        }
        Ok(tx)
    }
    fn digest_prefix(&self) -> Vec<u8> {
        let mut msg = vec![0, 0, 2, 0, 0, 0, 0, 0, 0, 0]; // epoch, SIGHASH_DEFAULT, version, locktime
        msg.extend(Sha256::digest(self.prevouts.concat()));
        msg.extend(Sha256::digest(
            self.amounts
                .iter()
                .flat_map(|n| n.to_le_bytes())
                .collect::<Vec<_>>(),
        ));
        msg.extend(Sha256::digest(
            self.scripts
                .iter()
                .flat_map(|s| field(s))
                .collect::<Vec<_>>(),
        ));
        msg.extend(Sha256::digest(self.sequence.repeat(self.prevouts.len())));
        msg.extend(Sha256::digest(self.outputs.concat()));
        msg.push(if self.leaf.is_some() { 2 } else { 0 });
        msg
    }
    fn digest(&self, prefix: &[u8], i: usize) -> Vec<u8> {
        let mut msg = prefix.to_vec();
        msg.extend((i as u32).to_le_bytes());
        if let Some((script, _, _)) = &self.leaf {
            msg.extend(leaf_hash(script));
            msg.extend([0, 255, 255, 255, 255]);
        }
        tagged(b"TapSighash", &msg)
    }
    pub async fn sign<T: serde::Serialize>(
        &self,
        h: &Host,
        refs: impl IntoIterator<Item = T>,
    ) -> Result<Vec<u8>> {
        let mut wire = vec![2, 0, 0, 0, 0, 1];
        wire.extend(compact(self.prevouts.len()));
        for p in &self.prevouts {
            wire.extend(p);
            wire.push(0);
            wire.extend(self.sequence);
        }
        wire.extend(compact(self.outputs.len()));
        wire.extend(self.outputs.concat());
        let prefix = self.digest_prefix();
        for (i, r) in refs.into_iter().enumerate() {
            let sig = h
                .call(
                    if self.leaf.is_some() {
                        "signReveal"
                    } else {
                        "signPayment"
                    },
                    json!([hex(&self.digest(&prefix, i)), r]),
                )
                .await;
            let message = if self.leaf.is_some() {
                "invalid bitcoin inscription signer result"
            } else {
                "invalid bitcoin wallet signer result"
            };
            let signature = bytes(&sig, 64, message)?;
            require(signature.len() == 64, message)?;
            wire.push(if self.leaf.is_some() { 3 } else { 1 });
            wire.extend(field(&signature));
            if let Some((script, control, _)) = &self.leaf {
                wire.extend(field(script));
                wire.extend(field(control));
            }
        }
        wire.extend([0; 4]);
        Ok(wire)
    }
    pub fn verify(&self, wire: &[u8], vbytes: usize, expected_fee: u64) -> Result<String> {
        let reveal = self.leaf.is_some();
        let tx = spending_transaction(wire).map_err(Failure::new)?;
        require(
            tx.version == [2, 0, 0, 0]
                && tx.lock == [0; 4]
                && tx.inputs.len() == self.prevouts.len()
                && tx.outputs.len() == self.outputs.len(),
            if reveal {
                "bitcoin inscription transaction shape changed"
            } else {
                "bitcoin payment transaction shape changed"
            },
        )?;
        for ((a, s), o) in tx.outputs.iter().zip(&self.outputs) {
            require(
                o[..8] == a.to_le_bytes() && o[8..] == field(s),
                if reveal {
                    "bitcoin inscription recipient changed"
                } else {
                    "bitcoin payment output changed"
                },
            )?;
        }
        let prefix = self.digest_prefix();
        for (i, input) in tx.inputs.iter().enumerate() {
            let w = &input.witness;
            require(
                input.prevout == self.prevouts[i]
                    && input.sequence == self.sequence
                    && input.script.is_empty()
                    && w.len() == if reveal { 3 } else { 1 }
                    && w[0].len() == 64,
                if reveal {
                    "bitcoin inscription transaction input changed"
                } else {
                    "bitcoin payment input changed"
                },
            )?;
            let key = if let Some((script, control, key)) = &self.leaf {
                require(
                    w[1] == script && w[2] == control,
                    "bitcoin inscription witness changed",
                )?;
                key.as_slice()
            } else {
                &self.scripts[i][2..]
            };
            let verified = VerifyingKey::from_slice(key)
                .and_then(|k| k.verify_raw(&self.digest(&prefix, i), &Signature::try_from(w[0])?))
                .is_ok();
            require(
                verified,
                if reveal {
                    "invalid bitcoin inscription signature"
                } else {
                    "invalid bitcoin payment signature"
                },
            )?;
        }
        let fee = self
            .amounts
            .iter()
            .sum::<u64>()
            .checked_sub(tx.outputs.iter().map(|(amount, _)| amount).sum());
        require(
            tx.weight <= MAX_WEIGHT && tx.weight.div_ceil(4) == vbytes && fee == Some(expected_fee),
            if reveal {
                "bitcoin inscription fee or weight changed"
            } else {
                "bitcoin payment fee or weight changed"
            },
        )?;
        Ok(tx.txid())
    }
}
