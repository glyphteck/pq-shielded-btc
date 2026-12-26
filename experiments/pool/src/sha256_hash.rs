//! Pure FIPS 180-4 SHA-256 note commitments, Merkle tree, and nullifiers.
//! Zero algebraic hashes (no Poseidon): the entire stack rests on SHA-256 alone.
use anyhow::{Result, ensure};

pub const TREE_DEPTH: usize = 20;
pub const MAX_VALUE: u64 = (1u64 << 52) - 1;

pub const TAG_OWNER: u32 = 1;
pub const TAG_NOTE: u32 = 2;
pub const TAG_NULLIFIER: u32 = 3;

pub type Digest = [u8; 32];
pub const ZERO_DIGEST: Digest = [0u8; 32];

pub const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

pub const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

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

pub fn bytes_to_words(b: &Digest) -> [u32; 8] {
    core::array::from_fn(|i| u32::from_be_bytes(b[4 * i..4 * (i + 1)].try_into().unwrap()))
}

pub fn words_to_bytes(w: &[u32; 8]) -> Digest {
    let mut out = [0u8; 32];
    for (i, &word) in w.iter().enumerate() {
        out[4 * i..4 * (i + 1)].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Exact FIPS 180-4 single-block SHA-256 compression from IV (`sha2::compress256`).
pub fn compress_words(block: [u32; 16]) -> [u32; 8] {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(&block);
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = IV;
    for t in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[t])
            .wrapping_add(w[t]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    [
        IV[0].wrapping_add(a),
        IV[1].wrapping_add(b),
        IV[2].wrapping_add(c),
        IV[3].wrapping_add(d),
        IV[4].wrapping_add(e),
        IV[5].wrapping_add(f),
        IV[6].wrapping_add(g),
        IV[7].wrapping_add(h),
    ]
}

pub fn compress(left: &Digest, right: &Digest) -> Digest {
    let l = bytes_to_words(left);
    let r = bytes_to_words(right);
    let mut block = [0u32; 16];
    block[..8].copy_from_slice(&l);
    block[8..].copy_from_slice(&r);
    words_to_bytes(&compress_words(block))
}

pub fn tag_block(tag: u32) -> Digest {
    let mut w = [0u32; 8];
    w[0] = tag;
    words_to_bytes(&w)
}

pub fn note_header(value: u64, asset: u32) -> Result<Digest> {
    ensure!(value <= MAX_VALUE, "value exceeds 52-bit bound");
    let w = [
        TAG_NOTE,
        value as u32,
        (value >> 32) as u32,
        asset,
        0,
        0,
        0,
        0,
    ];
    Ok(words_to_bytes(&w))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compress_matches_sha2_fips_180_4() {
        use sha2::Digest as _;
        // Standard NIST FIPS 180-4 single-block vector: SHA-256("abc").
        let mut block = [0u32; 16];
        block[0] = 0x6162_6380;
        block[15] = 24;
        let expected: [u8; 32] = sha2::Sha256::digest(b"abc").into();
        assert_eq!(words_to_bytes(&compress_words(block)), expected);
    }
}
