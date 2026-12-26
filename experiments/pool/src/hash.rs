//! Width-16 Poseidon2 over KoalaBear with Davies-Meyer feed-forward.
//! Every digest is 8 field elements (248 bits), encoded canonically in 32 bytes.
use anyhow::{Result, ensure};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{KoalaBear, default_koalabear_poseidon2_16};
use p3_symmetric::Permutation;

pub type F = KoalaBear;
pub const WIDTH: usize = 16;
pub const DIGEST_ELEMS: usize = 8;
pub const DIGEST_BYTES: usize = 4 * DIGEST_ELEMS;
pub const TREE_DEPTH: usize = 20;
pub const LIMB_BITS: usize = 26;
pub const RADIX: u64 = 1 << LIMB_BITS;
pub const MAX_VALUE: u64 = RADIX * RADIX - 1;

pub const TAG_OWNER: u32 = 1;
pub const TAG_NOTE: u32 = 2;
pub const TAG_NULLIFIER: u32 = 3;

pub type Digest = [F; DIGEST_ELEMS];
pub const ZERO_DIGEST: Digest = [F::ZERO; DIGEST_ELEMS];

#[derive(Clone, Debug)]
pub struct PathStep {
    pub sibling: Digest,
    pub right: bool,
}

#[derive(Clone, Debug)]
pub struct InputNote {
    pub value: u64,
    pub sk: Digest,
    pub blinding: Digest,
    pub path: Vec<PathStep>,
}

#[derive(Clone, Debug)]
pub struct OutputNote {
    pub value: u64,
    pub owner: Digest,
    pub blinding: Digest,
}

pub fn limbs(value: u64) -> Result<[F; 2]> {
    ensure!(value <= MAX_VALUE, "value exceeds 52-bit bound");
    Ok([
        F::from_u32((value & (RADIX - 1)) as u32),
        F::from_u32((value >> LIMB_BITS) as u32),
    ])
}

pub fn digest_to_bytes(d: &Digest) -> [u8; DIGEST_BYTES] {
    let mut out = [0u8; DIGEST_BYTES];
    for (i, &elem) in d.iter().enumerate() {
        out[4 * i..4 * (i + 1)].copy_from_slice(&elem.as_canonical_u32().to_le_bytes());
    }
    out
}

pub fn digest_from_bytes(bytes: &[u8; DIGEST_BYTES]) -> Result<Digest> {
    let mut out = ZERO_DIGEST;
    for i in 0..DIGEST_ELEMS {
        let raw = u32::from_le_bytes(bytes[4 * i..4 * (i + 1)].try_into().unwrap());
        ensure!(raw < F::ORDER_U32, "noncanonical field element");
        out[i] = F::from_u32(raw);
    }
    Ok(out)
}

/// Deterministic reduction from 32 arbitrary entropy bytes into a valid 8-element digest.
/// Uses 28 bits per element (224+ bits) or canonical modulo reduction from 64 bytes.
pub fn digest_from_uniform(seed: &[u8; 64]) -> Digest {
    let p = u64::from(F::ORDER_U32);
    core::array::from_fn(|i| {
        let word = u64::from_le_bytes(seed[8 * i..8 * (i + 1)].try_into().unwrap());
        F::from_u32((word % p) as u32)
    })
}

/// 2-to-1 compression: `Poseidon2_16(left || right)[0..8] + left[0..8]`.
/// Feed-forward prevents trivial permutation inversion when both inputs are free.
pub fn compress(left: &Digest, right: &Digest) -> Digest {
    let mut state = [F::ZERO; WIDTH];
    state[..DIGEST_ELEMS].copy_from_slice(left);
    state[DIGEST_ELEMS..].copy_from_slice(right);
    default_koalabear_poseidon2_16().permute_mut(&mut state);
    core::array::from_fn(|i| state[i] + left[i])
}

pub fn tag_block(tag: u32) -> Digest {
    let mut out = ZERO_DIGEST;
    out[0] = F::from_u32(tag);
    out
}

pub fn note_header(value: u64, asset: u32) -> Result<Digest> {
    let [lo, hi] = limbs(value)?;
    let mut out = ZERO_DIGEST;
    out[0] = F::from_u32(TAG_NOTE);
    out[1] = lo;
    out[2] = hi;
    out[3] = F::from_u32(asset);
    Ok(out)
}

pub fn owner(sk: &Digest) -> Digest {
    compress(&tag_block(TAG_OWNER), sk)
}

pub fn hidden_owner(owner: &Digest, blinding: &Digest) -> Digest {
    compress(owner, blinding)
}

pub fn commitment_from_hidden(value: u64, asset: u32, hidden: &Digest) -> Result<Digest> {
    Ok(compress(&note_header(value, asset)?, hidden))
}

pub fn commitment(value: u64, asset: u32, owner: &Digest, blinding: &Digest) -> Result<Digest> {
    commitment_from_hidden(value, asset, &hidden_owner(owner, blinding))
}

pub fn nullifier(cm: &Digest, sk: &Digest) -> Digest {
    let mid = compress(&tag_block(TAG_NULLIFIER), cm);
    compress(&mid, sk)
}

pub fn merkle_step(cur: &Digest, step: &PathStep) -> Digest {
    if step.right {
        compress(&step.sibling, cur)
    } else {
        compress(cur, &step.sibling)
    }
}

pub fn bytes_to_limbs16(bytes: &[u8; 32]) -> [F; 16] {
    core::array::from_fn(|i| {
        F::from_u32(u32::from(u16::from_le_bytes([
            bytes[2 * i],
            bytes[2 * i + 1],
        ])))
    })
}
