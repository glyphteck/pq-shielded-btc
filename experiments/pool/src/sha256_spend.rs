//! Pure SHA-256-only STARK for private transfers (1..=64 outputs) and
//! custodian-free unilateral exits (0..=1 change note). Zero Poseidon or
//! algebraic hashes anywhere in the stack: SHA-256 all the way down.
//!
//! Layout: exact STRIDE = 64 rows per FIPS 180-4 SHA-256 compression.
//! Round 63 fuses Davies-Meyer `+ IV` directly into `next[OUT_HOLD]`, so
//! 27 SHA-256 compressions (1-recipient + change) fit in 2,048 rows.
use crate::{
    ASSET, Hash, MAX_OUTPUTS,
    hash::F,
    sha256_hash::{
        self, Digest, IV, InputNote, K, MAX_VALUE, OutputNote, TAG_NOTE, TAG_NULLIFIER, TAG_OWNER,
        TREE_DEPTH, bytes_to_words,
    },
    stark::{
        FriSettings, PROVER_ENTROPY_BYTES, SecurityBits, config, decode_proof, encode_proof,
        rows_for_zk, security,
    },
};
use anyhow::{Context, Result, ensure};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use std::borrow::Cow;

/// V1: 128-bit conjectured FRI soundness (rate 1/64, 18 queries, 22-bit grinding)
/// — safe within 8 GB RAM even at 8,192 rows (64-output batches).
pub const SHA256_V1_PARAMS: FriSettings = FriSettings {
    log_blowup: 6,
    num_queries: 18,
    max_log_arity: 3,
    log_final_poly_len: 5,
    batch_pow_bits: 16,
    commit_pow_bits: 8,
    query_pow_bits: 22,
    ood_pow_bits: 16,
};

/// V2: 128-bit conjectured FRI soundness (rate 1/128, 16 queries, 20-bit grinding)
/// — smaller proofs on the exact same pure-SHA-256 note/Merkle state tree.
pub const SHA256_V2_PARAMS: FriSettings = FriSettings {
    log_blowup: 7,
    num_queries: 16,
    max_log_arity: 3,
    log_final_poly_len: 5,
    batch_pow_bits: 16,
    commit_pow_bits: 8,
    query_pow_bits: 20,
    ood_pow_bits: 16,
};

const STRIDE: usize = 64;
const INPUT_BLOCKS: usize = 5 + TREE_DEPTH; // OWNER, HIDDEN, INPUT_CM, TREE_DEPTH*MERKLE, NF_IN, NF_OUT
const MAX_PROOF_BYTES: usize = 320 * 1024;
const RADIX16: u64 = 1 << 16;

// --- Trace columns ---
const A_BITS: usize = 0; // 0..32
const B_BITS: usize = A_BITS + 32; // 32..64
const C_BITS: usize = B_BITS + 32; // 64..96
const E_BITS: usize = C_BITS + 32; // 96..128
const F_BITS: usize = E_BITS + 32; // 128..160
const G_BITS: usize = F_BITS + 32; // 160..192
const D_LIMB: usize = G_BITS + 32; // 192..194 (lo, hi)
const H_LIMB: usize = D_LIMB + 2; // 194..196 (lo, hi)
const W_CUR: usize = H_LIMB + 2; // 196..228 (32 bits of W[t])
const W_S0: usize = W_CUR + 32; // 228..260 (32 bits of W[t-15]; reused for SUM[0..2] range on row 0)
const W_S1: usize = W_S0 + 32; // 260..292 (32 bits of W[t-2]; reused for SUM[2..4] range on row 0)
const W_RING: usize = W_S1 + 32; // 292..324 (16 words x 2 16-bit limbs)
const A_CARRY: usize = W_RING + 32; // 324..330 (lo: 3 bits, hi: 3 bits -> 0..8)
const E_CARRY: usize = A_CARRY + 6; // 330..336 (lo: 3 bits, hi: 3 bits -> 0..8)
const W_CARRY: usize = E_CARRY + 6; // 336..340 (lo: 2 bits, hi: 2 bits -> 0..4)
const OUT_CARRY: usize = W_CARRY + 4; // 340..352 (6 words x 2 1-bit carries on round 63)
const OUT_HOLD: usize = OUT_CARRY + 12; // 352..368 (8 words x 2 16-bit limbs)
const SK: usize = OUT_HOLD + 16; // 368..384 (8 words x 2 16-bit limbs)
const CM: usize = SK + 16; // 384..400 (8 words x 2 16-bit limbs)
const VALUE: usize = CM + 16; // 400..404 (4 x 16-bit limbs, VALUE[3] < 16)
const SUM: usize = VALUE + 4; // 404..408 (4 x 16-bit limbs, SUM[3] < 16)
const SUM_CARRY: usize = SUM + 4; // 408..411 (3 boolean carry bits)
const SIDE: usize = SUM_CARRY + 3; // 411
const COLS: usize = SIDE + 1; // 412

// --- Public values (all 16-bit limbs, 16 elems per 32-byte digest) ---
const PV_ROOT: usize = 0; // 0..16
const PV_NF: usize = 16; // 16..32
const PV_ASSET: usize = 32; // 32 (lo 16-bit; asset=0)
const PV_EXIT_TOTAL: usize = 33; // 33..37 (4 x 16-bit limbs)
// Followed by fee(4), payout_sats(4), payout_recipient(16), memo_hash(16) bound into transcript.
const PV_OUTPUTS: usize = 77; // 77..77 + 16*n

// --- Periodic columns ---
// Period-64 SHA-256 schedule:
const PER_IS_ROW0: usize = 0; // row 0 (a..h == IV)
const PER_IS_MID: usize = 1; // rows 0..63 (normal round transition + W_RING shift)
const PER_IS_LAST: usize = 2; // row 63 (fused round 63 + IV -> next[OUT_HOLD])
const PER_IS_SCHED: usize = 3; // rows 16..64 (W[t] schedule)
const PER_HOLD_OUT: usize = 4; // rows 0..15 (hold OUT_HOLD across input rows 0..16)
const PER_K_LO: usize = 5;
const PER_K_HI: usize = 6;
const PER_WORD_L: usize = 7; // 7..15 (rows 0..8)
const PER_WORD_R: usize = 15; // 15..23 (rows 8..16)
// Full-trace selectors:
const PER_SUM_RANGE: usize = 23; // row 0 of blocks 0..=n
const PER_HOLD_VAL: usize = 24;
const PER_HOLD_SK: usize = 25;
const PER_HOLD_CM: usize = 26;
const PER_HOLD_SIDE: usize = 27;
const PER_ADD: usize = 28; // row 63 of output blocks 0..n
const PER_HEADER: usize = 29; // rows 0..8 of output blocks + INPUT_CM
const PER_OWNER: usize = 30; // row 0 of OWNER (SUM == VALUE)
const PER_OWNER_TAG: usize = 31; // rows 0..8 of OWNER
const PER_OWNER_SK: usize = 32; // rows 8..16 of OWNER & NF_OUT
const PER_CHAIN_LEFT: usize = 33; // rows 0..8 of HIDDEN & NF_OUT
const PER_CHAIN_RIGHT: usize = 34; // rows 8..16 of INPUT_CM
const PER_LATCH_CM: usize = 35; // row 0 of MERKLE0 (OUT_HOLD == CM)
const PER_MERKLE_L: usize = 36; // rows 0..8 of MERKLE blocks
const PER_MERKLE_R: usize = 37; // rows 8..16 of MERKLE blocks
const PER_ANCHOR: usize = 38; // row 0 of NF_IN (OUT_HOLD == PV_ROOT)
const PER_NF_TAG: usize = 39; // rows 0..8 of NF_IN
const PER_NF_CM: usize = 40; // rows 8..16 of NF_IN
const PER_NF_END: usize = 41; // row 0 of padding block after NF_OUT (OUT_HOLD == PV_NF)
const PER_OUTPUT: usize = 42; // 42..42+n (row 0 of block j+1: OUT_HOLD == PV_OUTPUTS[j])

#[derive(Clone)]
pub struct Sha256Spend {
    pub anchor: u32,
    pub nullifier: Digest,
    pub fee: u64,
    pub payout_sats: u64,
    pub payout_recipient: Hash,
    pub commitments: Vec<Digest>,
}

fn limbs4(v: u64) -> Result<[F; 4]> {
    ensure!(v <= MAX_VALUE, "value exceeds 52-bit bound");
    Ok([
        F::from_u32((v & 0xffff) as u32),
        F::from_u32(((v >> 16) & 0xffff) as u32),
        F::from_u32(((v >> 32) & 0xffff) as u32),
        F::from_u32(((v >> 48) & 0xffff) as u32),
    ])
}

fn digest_to_limbs16(d: &Digest) -> [F; 16] {
    let words = bytes_to_words(d);
    core::array::from_fn(|i| {
        let w = words[i / 2];
        if i % 2 == 0 {
            F::from_u32(w & 0xffff)
        } else {
            F::from_u32(w >> 16)
        }
    })
}

fn write_bits(dst: &mut [F], word: u32) {
    for i in 0..32 {
        dst[i] = F::from_u32((word >> i) & 1);
    }
}

fn write_u16_pair(dst: &mut [F], word: u32) {
    dst[0] = F::from_u32(word & 0xffff);
    dst[1] = F::from_u32(word >> 16);
}

fn write_small_bits(dst: &mut [F], val: u32, nbits: usize) {
    for i in 0..nbits {
        dst[i] = F::from_u32((val >> i) & 1);
    }
}

#[inline]
fn xor3<E: PrimeCharacteristicRing + Clone>(p: &E, q: &E, r: &E) -> E {
    let pq = p.clone() * q.clone();
    let pr = p.clone() * r.clone();
    let qr = q.clone() * r.clone();
    let pqr = pq.clone() * r.clone();
    p.clone() + q.clone() + r.clone() - (pq + pr + qr) * E::from_u32(2) + pqr * E::from_u32(4)
}

#[inline]
fn maj<E: PrimeCharacteristicRing + Clone>(a: &E, b: &E, c: &E) -> E {
    let ab = a.clone() * b.clone();
    let ac = a.clone() * c.clone();
    let bc = b.clone() * c.clone();
    let abc = ab.clone() * c.clone();
    ab + ac + bc - abc * E::from_u32(2)
}

#[inline]
fn ch<E: PrimeCharacteristicRing + Clone>(e: &E, f: &E, g: &E) -> E {
    e.clone() * f.clone() + (E::ONE - e.clone()) * g.clone()
}

#[inline]
fn pack16<E: PrimeCharacteristicRing + Clone>(bits: &[E]) -> E {
    let mut acc = E::ZERO;
    for (i, b) in bits.iter().enumerate() {
        acc += b.clone() * E::from_u32(1 << i);
    }
    acc
}

fn sigma0_limbs<E: PrimeCharacteristicRing + Clone>(a: &[E]) -> (E, E) {
    let bit = |i: usize| xor3(&a[(i + 2) % 32], &a[(i + 13) % 32], &a[(i + 22) % 32]);
    let lo: Vec<E> = (0..16).map(bit).collect();
    let hi: Vec<E> = (16..32).map(bit).collect();
    (pack16(&lo), pack16(&hi))
}

fn sigma1_limbs<E: PrimeCharacteristicRing + Clone>(e: &[E]) -> (E, E) {
    let bit = |i: usize| xor3(&e[(i + 6) % 32], &e[(i + 11) % 32], &e[(i + 25) % 32]);
    let lo: Vec<E> = (0..16).map(bit).collect();
    let hi: Vec<E> = (16..32).map(bit).collect();
    (pack16(&lo), pack16(&hi))
}

fn small_sigma0_limbs<E: PrimeCharacteristicRing + Clone>(x: &[E]) -> (E, E) {
    let bit = |i: usize| {
        let p = &x[(i + 7) % 32];
        let q = &x[(i + 18) % 32];
        if i + 3 < 32 {
            xor3(p, q, &x[i + 3])
        } else {
            p.clone() + q.clone() - p.clone() * q.clone() * E::from_u32(2)
        }
    };
    let lo: Vec<E> = (0..16).map(bit).collect();
    let hi: Vec<E> = (16..32).map(bit).collect();
    (pack16(&lo), pack16(&hi))
}

fn small_sigma1_limbs<E: PrimeCharacteristicRing + Clone>(x: &[E]) -> (E, E) {
    let bit = |i: usize| {
        let p = &x[(i + 17) % 32];
        let q = &x[(i + 19) % 32];
        if i + 10 < 32 {
            xor3(p, q, &x[i + 10])
        } else {
            p.clone() + q.clone() - p.clone() * q.clone() * E::from_u32(2)
        }
    };
    let lo: Vec<E> = (0..16).map(bit).collect();
    let hi: Vec<E> = (16..32).map(bit).collect();
    (pack16(&lo), pack16(&hi))
}

fn maj_limbs<E: PrimeCharacteristicRing + Clone>(a: &[E], b: &[E], c: &[E]) -> (E, E) {
    let lo: Vec<E> = (0..16).map(|i| maj(&a[i], &b[i], &c[i])).collect();
    let hi: Vec<E> = (16..32).map(|i| maj(&a[i], &b[i], &c[i])).collect();
    (pack16(&lo), pack16(&hi))
}

fn ch_limbs<E: PrimeCharacteristicRing + Clone>(e: &[E], f: &[E], g: &[E]) -> (E, E) {
    let lo: Vec<E> = (0..16).map(|i| ch(&e[i], &f[i], &g[i])).collect();
    let hi: Vec<E> = (16..32).map(|i| ch(&e[i], &f[i], &g[i])).collect();
    (pack16(&lo), pack16(&hi))
}

/// Fill one 64-row SHA-256 compression block; returns the 8 output words (which are
/// written into `OUT_HOLD` on row 0..16 of the next block if `next_row < rows`).
fn fill_sha256_block(
    trace: &mut [F],
    total_rows: usize,
    start_row: usize,
    input: [u32; 16],
) -> [u32; 8] {
    let mut w = [0u32; 64];
    w[..16].copy_from_slice(&input);
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = IV;
    let mut ring = [0u32; 16];

    for t in 0..64 {
        let row = start_row + t;
        let r = &mut trace[row * COLS..(row + 1) * COLS];
        write_bits(&mut r[A_BITS..A_BITS + 32], a);
        write_bits(&mut r[B_BITS..B_BITS + 32], b);
        write_bits(&mut r[C_BITS..C_BITS + 32], c);
        write_bits(&mut r[E_BITS..E_BITS + 32], e);
        write_bits(&mut r[F_BITS..F_BITS + 32], f);
        write_bits(&mut r[G_BITS..G_BITS + 32], g);
        write_u16_pair(&mut r[D_LIMB..D_LIMB + 2], d);
        write_u16_pair(&mut r[H_LIMB..H_LIMB + 2], h);
        write_bits(&mut r[W_CUR..W_CUR + 32], w[t]);
        for k in 0..16 {
            write_u16_pair(&mut r[W_RING + 2 * k..W_RING + 2 * k + 2], ring[k]);
        }

        if t >= 16 {
            write_bits(&mut r[W_S0..W_S0 + 32], ring[14]);
            write_bits(&mut r[W_S1..W_S1 + 32], ring[1]);
            let s0 = ring[14].rotate_right(7) ^ ring[14].rotate_right(18) ^ (ring[14] >> 3);
            let s1 = ring[1].rotate_right(17) ^ ring[1].rotate_right(19) ^ (ring[1] >> 10);
            let w_lo = (s1 & 0xffff) + (ring[6] & 0xffff) + (s0 & 0xffff) + (ring[15] & 0xffff);
            let wc_lo = w_lo >> 16;
            let w_hi = (s1 >> 16) + (ring[6] >> 16) + (s0 >> 16) + (ring[15] >> 16) + wc_lo;
            let wc_hi = w_hi >> 16;
            write_small_bits(&mut r[W_CARRY..W_CARRY + 2], wc_lo, 2);
            write_small_bits(&mut r[W_CARRY + 2..W_CARRY + 4], wc_hi, 2);
        }

        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch_v = (e & f) ^ ((!e) & g);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj_v = (a & b) ^ (a & c) ^ (b & c);

        let base_lo =
            (h & 0xffff) + (s1 & 0xffff) + (ch_v & 0xffff) + (K[t] & 0xffff) + (w[t] & 0xffff);
        let base_hi = (h >> 16) + (s1 >> 16) + (ch_v >> 16) + (K[t] >> 16) + (w[t] >> 16);

        if t < 63 {
            let e_lo_sum = (d & 0xffff) + base_lo;
            let ec_lo = e_lo_sum >> 16;
            let e_hi_sum = (d >> 16) + base_hi + ec_lo;
            let ec_hi = e_hi_sum >> 16;
            write_small_bits(&mut r[E_CARRY..E_CARRY + 3], ec_lo, 3);
            write_small_bits(&mut r[E_CARRY + 3..E_CARRY + 6], ec_hi, 3);

            let a_lo_sum = base_lo + (s0 & 0xffff) + (maj_v & 0xffff);
            let ac_lo = a_lo_sum >> 16;
            let a_hi_sum = base_hi + (s0 >> 16) + (maj_v >> 16) + ac_lo;
            let ac_hi = a_hi_sum >> 16;
            write_small_bits(&mut r[A_CARRY..A_CARRY + 3], ac_lo, 3);
            write_small_bits(&mut r[A_CARRY + 3..A_CARRY + 6], ac_hi, 3);

            // Advance ring & state
            for k in (1..16).rev() {
                ring[k] = ring[k - 1];
            }
            ring[0] = w[t];

            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch_v)
                .wrapping_add(K[t])
                .wrapping_add(w[t]);
            let t2 = s0.wrapping_add(maj_v);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        } else {
            // Round 63: fuse `+ IV` into OUT_HOLD of next block.
            let e_lo_sum = (IV[4] & 0xffff) + (d & 0xffff) + base_lo;
            let ec_lo = e_lo_sum >> 16;
            let e_hi_sum = (IV[4] >> 16) + (d >> 16) + base_hi + ec_lo;
            let ec_hi = e_hi_sum >> 16;
            write_small_bits(&mut r[E_CARRY..E_CARRY + 3], ec_lo, 3);
            write_small_bits(&mut r[E_CARRY + 3..E_CARRY + 6], ec_hi, 3);

            let a_lo_sum = (IV[0] & 0xffff) + base_lo + (s0 & 0xffff) + (maj_v & 0xffff);
            let ac_lo = a_lo_sum >> 16;
            let a_hi_sum = (IV[0] >> 16) + base_hi + (s0 >> 16) + (maj_v >> 16) + ac_lo;
            let ac_hi = a_hi_sum >> 16;
            write_small_bits(&mut r[A_CARRY..A_CARRY + 3], ac_lo, 3);
            write_small_bits(&mut r[A_CARRY + 3..A_CARRY + 6], ac_hi, 3);

            let pairs = [
                (IV[1], a),
                (IV[2], b),
                (IV[3], c),
                (IV[5], e),
                (IV[6], f),
                (IV[7], g),
            ];
            for (idx, (iv_w, state_w)) in pairs.into_iter().enumerate() {
                let lo = (iv_w & 0xffff) + (state_w & 0xffff);
                let c_lo = lo >> 16;
                let hi = (iv_w >> 16) + (state_w >> 16) + c_lo;
                let c_hi = hi >> 16;
                r[OUT_CARRY + 2 * idx] = F::from_u32(c_lo);
                r[OUT_CARRY + 2 * idx + 1] = F::from_u32(c_hi);
            }

            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch_v)
                .wrapping_add(K[63])
                .wrapping_add(w[63]);
            let t2 = s0.wrapping_add(maj_v);
            let out = [
                IV[0].wrapping_add(t1.wrapping_add(t2)),
                IV[1].wrapping_add(a),
                IV[2].wrapping_add(b),
                IV[3].wrapping_add(c),
                IV[4].wrapping_add(d.wrapping_add(t1)),
                IV[5].wrapping_add(e),
                IV[6].wrapping_add(f),
                IV[7].wrapping_add(g),
            ];

            let next_start = start_row + STRIDE;
            if next_start < total_rows {
                for off in 0..16 {
                    let nr = &mut trace[(next_start + off) * COLS..(next_start + off + 1) * COLS];
                    for k in 0..8 {
                        write_u16_pair(&mut nr[OUT_HOLD + 2 * k..OUT_HOLD + 2 * k + 2], out[k]);
                    }
                }
            }
            return out;
        }
    }
    unreachable!()
}

pub(crate) struct Sha256SpendAir {
    n: usize,
    pub(crate) rows: usize,
    periodic: Vec<Vec<F>>,
}

impl Sha256SpendAir {
    pub(crate) fn new(n: usize) -> Result<Self> {
        ensure!(n <= MAX_OUTPUTS, "too many outputs");
        // Need at least 1 trailing padding block after NF_OUT so row 0 of that block holds PV_NF.
        let total_blocks = n + INPUT_BLOCKS + 1;
        let rows = (total_blocks * STRIDE).next_power_of_two().max(rows_for_zk(
            SHA256_V1_PARAMS
                .num_queries
                .max(SHA256_V2_PARAMS.num_queries),
        ));
        let mut p = Vec::with_capacity(PER_OUTPUT + n);

        // Period-64 SHA-256 columns
        let mut is_row0 = vec![F::ZERO; STRIDE];
        is_row0[0] = F::ONE;
        p.push(is_row0);

        let mut is_mid = vec![F::ZERO; STRIDE];
        is_mid[0..63].fill(F::ONE);
        p.push(is_mid);

        let mut is_last = vec![F::ZERO; STRIDE];
        is_last[63] = F::ONE;
        p.push(is_last);

        let mut is_sched = vec![F::ZERO; STRIDE];
        is_sched[16..64].fill(F::ONE);
        p.push(is_sched);

        let mut hold_out = vec![F::ZERO; STRIDE];
        hold_out[0..15].fill(F::ONE);
        p.push(hold_out);

        p.push(K.iter().map(|&k| F::from_u32(k & 0xffff)).collect());
        p.push(K.iter().map(|&k| F::from_u32(k >> 16)).collect());

        for k in 0..8 {
            let mut col = vec![F::ZERO; STRIDE];
            col[k] = F::ONE;
            p.push(col);
        }
        for k in 0..8 {
            let mut col = vec![F::ZERO; STRIDE];
            col[8 + k] = F::ONE;
            p.push(col);
        }

        // Full-trace selectors
        let mut sum_range = vec![F::ZERO; rows];
        let mut hold_val = vec![F::ZERO; rows];
        let mut hold_sk = vec![F::ZERO; rows];
        let mut hold_cm = vec![F::ZERO; rows];
        let mut hold_side = vec![F::ZERO; rows];
        let mut add = vec![F::ZERO; rows];
        let mut header = vec![F::ZERO; rows];
        let mut owner = vec![F::ZERO; rows];
        let mut owner_tag = vec![F::ZERO; rows];
        let mut owner_sk = vec![F::ZERO; rows];
        let mut chain_left = vec![F::ZERO; rows];
        let mut chain_right = vec![F::ZERO; rows];
        let mut latch_cm = vec![F::ZERO; rows];
        let mut merkle_l = vec![F::ZERO; rows];
        let mut merkle_r = vec![F::ZERO; rows];
        let mut anchor = vec![F::ZERO; rows];
        let mut nf_tag = vec![F::ZERO; rows];
        let mut nf_cm = vec![F::ZERO; rows];
        let mut nf_end = vec![F::ZERO; rows];
        let mut outputs = vec![vec![F::ZERO; rows]; n];

        for j in 0..=n {
            sum_range[j * STRIDE] = F::ONE;
        }
        for j in 0..n {
            let start = j * STRIDE;
            hold_val[start..start + STRIDE - 1].fill(F::ONE);
            header[start..start + 8].fill(F::ONE);
            outputs[j][(j + 1) * STRIDE] = F::ONE;
            add[start + 63] = F::ONE;
        }

        let b_owner = n;
        let b_hidden = n + 1;
        let b_cm = n + 2;
        let b_merkle0 = n + 3;
        let b_nf_in = b_merkle0 + TREE_DEPTH;
        let b_nf_out = b_nf_in + 1;

        owner[b_owner * STRIDE] = F::ONE;
        owner_tag[b_owner * STRIDE..b_owner * STRIDE + 8].fill(F::ONE);
        owner_sk[b_owner * STRIDE + 8..b_owner * STRIDE + 16].fill(F::ONE);
        hold_val[b_owner * STRIDE..b_cm * STRIDE + 8].fill(F::ONE);
        hold_sk[b_owner * STRIDE..b_nf_out * STRIDE + 16].fill(F::ONE);

        chain_left[b_hidden * STRIDE..b_hidden * STRIDE + 8].fill(F::ONE);

        header[b_cm * STRIDE..b_cm * STRIDE + 8].fill(F::ONE);
        chain_right[b_cm * STRIDE + 8..b_cm * STRIDE + 16].fill(F::ONE);

        latch_cm[b_merkle0 * STRIDE] = F::ONE;
        hold_cm[b_merkle0 * STRIDE..b_nf_in * STRIDE + 16].fill(F::ONE);

        for i in 0..TREE_DEPTH {
            let ms = (b_merkle0 + i) * STRIDE;
            hold_side[ms..ms + 15].fill(F::ONE);
            merkle_l[ms..ms + 8].fill(F::ONE);
            merkle_r[ms + 8..ms + 16].fill(F::ONE);
        }

        anchor[b_nf_in * STRIDE] = F::ONE;
        nf_tag[b_nf_in * STRIDE..b_nf_in * STRIDE + 8].fill(F::ONE);
        nf_cm[b_nf_in * STRIDE + 8..b_nf_in * STRIDE + 16].fill(F::ONE);

        chain_left[b_nf_out * STRIDE..b_nf_out * STRIDE + 8].fill(F::ONE);
        owner_sk[b_nf_out * STRIDE + 8..b_nf_out * STRIDE + 16].fill(F::ONE);

        nf_end[(b_nf_out + 1) * STRIDE] = F::ONE;

        p.push(sum_range);
        p.push(hold_val);
        p.push(hold_sk);
        p.push(hold_cm);
        p.push(hold_side);
        p.push(add);
        p.push(header);
        p.push(owner);
        p.push(owner_tag);
        p.push(owner_sk);
        p.push(chain_left);
        p.push(chain_right);
        p.push(latch_cm);
        p.push(merkle_l);
        p.push(merkle_r);
        p.push(anchor);
        p.push(nf_tag);
        p.push(nf_cm);
        p.push(nf_end);
        p.extend(outputs);

        Ok(Self {
            n,
            rows,
            periodic: p,
        })
    }

    pub(crate) fn trace(
        &self,
        input: &InputNote,
        outputs: &[OutputNote],
        exit_total: u64,
    ) -> Result<RowMajorMatrix<F>> {
        ensure!(
            input.path.len() == TREE_DEPTH && self.n == outputs.len(),
            "unexpected input shape"
        );
        ensure!(
            input.value > 0 && input.value <= MAX_VALUE && exit_total <= MAX_VALUE,
            "value out of range"
        );
        let mut trace = vec![F::ZERO; self.rows * COLS];
        let mut sum = exit_total;

        // Helper to write SUM range bits into W_S0/W_S1 on row 0 (unused by schedule!)
        let write_sum_bits = |trace: &mut [F], row: usize, s: u64| {
            let r = &mut trace[row * COLS..(row + 1) * COLS];
            write_bits(&mut r[W_S0..W_S0 + 32], s as u32);
            write_bits(&mut r[W_S1..W_S1 + 32], (s >> 32) as u32);
        };

        // Output blocks 0..n
        for (j, o) in outputs.iter().enumerate() {
            ensure!(o.value <= MAX_VALUE, "output value out of range");
            let start = j * STRIDE;
            let hdr = bytes_to_words(&sha256_hash::note_header(o.value, ASSET)?);
            let hid = bytes_to_words(&sha256_hash::hidden_owner(&o.owner, &o.blinding));
            let mut blk = [0u32; 16];
            blk[..8].copy_from_slice(&hdr);
            blk[8..].copy_from_slice(&hid);
            let _ = fill_sha256_block(&mut trace, self.rows, start, blk);
            let val_l = limbs4(o.value)?;
            let sum_l = limbs4(sum)?;
            for off in 0..STRIDE {
                let r = &mut trace[(start + off) * COLS..(start + off + 1) * COLS];
                r[VALUE..VALUE + 4].copy_from_slice(&val_l);
                r[SUM..SUM + 4].copy_from_slice(&sum_l);
            }
            write_sum_bits(&mut trace, start, sum);

            // Compute exact 16-bit limb carries for sum + o.value on row 63.
            let mut c = 0u64;
            let mut carries = [F::ZERO; 3];
            for k in 0..3 {
                let sv = (sum >> (16 * k)) & 0xffff;
                let ov = (o.value >> (16 * k)) & 0xffff;
                c = (sv + ov + c) >> 16;
                carries[k] = F::from_u64(c);
            }
            trace[(start + 63) * COLS + SUM_CARRY..(start + 63) * COLS + SUM_CARRY + 3]
                .copy_from_slice(&carries);
            sum = sum.checked_add(o.value).context("sum overflow")?;
        }
        ensure!(input.value == sum, "value not conserved");

        let b_owner = self.n;
        let b_hidden = self.n + 1;
        let b_cm = self.n + 2;
        let b_merkle0 = self.n + 3;
        let b_nf_in = b_merkle0 + TREE_DEPTH;
        let b_nf_out = b_nf_in + 1;

        let val_l = limbs4(input.value)?;
        let sum_l = limbs4(sum)?;
        for row in b_owner * STRIDE..self.rows {
            let r = &mut trace[row * COLS..(row + 1) * COLS];
            r[SUM..SUM + 4].copy_from_slice(&sum_l);
            if row < b_cm * STRIDE + 9 {
                r[VALUE..VALUE + 4].copy_from_slice(&val_l);
            }
        }
        write_sum_bits(&mut trace, b_owner * STRIDE, sum);

        // OWNER block
        let sk_w = bytes_to_words(&input.sk);
        let mut owner_in = [0u32; 16];
        owner_in[0] = TAG_OWNER;
        owner_in[8..].copy_from_slice(&sk_w);
        let owner_w = fill_sha256_block(&mut trace, self.rows, b_owner * STRIDE, owner_in);

        // HIDDEN block
        let blind_w = bytes_to_words(&input.blinding);
        let mut hidden_in = [0u32; 16];
        hidden_in[..8].copy_from_slice(&owner_w);
        hidden_in[8..].copy_from_slice(&blind_w);
        let hidden_w = fill_sha256_block(&mut trace, self.rows, b_hidden * STRIDE, hidden_in);

        // INPUT_CM block
        let hdr_w = bytes_to_words(&sha256_hash::note_header(input.value, ASSET)?);
        let mut cm_in = [0u32; 16];
        cm_in[..8].copy_from_slice(&hdr_w);
        cm_in[8..].copy_from_slice(&hidden_w);
        let cm_w = fill_sha256_block(&mut trace, self.rows, b_cm * STRIDE, cm_in);

        // Hold SK and CM registers across their spans
        let sk_l = digest_to_limbs16(&input.sk);
        let cm_l = digest_to_limbs16(&sha256_hash::words_to_bytes(&cm_w));
        for row in b_owner * STRIDE..b_nf_out * STRIDE + 17 {
            trace[row * COLS + SK..row * COLS + SK + 16].copy_from_slice(&sk_l);
        }
        for row in b_merkle0 * STRIDE..b_nf_in * STRIDE + 17 {
            trace[row * COLS + CM..row * COLS + CM + 16].copy_from_slice(&cm_l);
        }

        // 20 Merkle levels
        let mut cur_w = cm_w;
        for (i, step) in input.path.iter().enumerate() {
            let ms = (b_merkle0 + i) * STRIDE;
            for off in 0..16 {
                trace[(ms + off) * COLS + SIDE] = F::from_bool(step.right);
            }
            let sib_w = bytes_to_words(&step.sibling);
            let mut m_in = [0u32; 16];
            if step.right {
                m_in[..8].copy_from_slice(&sib_w);
                m_in[8..].copy_from_slice(&cur_w);
            } else {
                m_in[..8].copy_from_slice(&cur_w);
                m_in[8..].copy_from_slice(&sib_w);
            }
            cur_w = fill_sha256_block(&mut trace, self.rows, ms, m_in);
        }

        // NF_IN block
        let mut nf_in_blk = [0u32; 16];
        nf_in_blk[0] = TAG_NULLIFIER;
        nf_in_blk[8..].copy_from_slice(&cm_w);
        let nf_mid_w = fill_sha256_block(&mut trace, self.rows, b_nf_in * STRIDE, nf_in_blk);

        // NF_OUT block
        let mut nf_out_blk = [0u32; 16];
        nf_out_blk[..8].copy_from_slice(&nf_mid_w);
        nf_out_blk[8..].copy_from_slice(&sk_w);
        let _ = fill_sha256_block(&mut trace, self.rows, b_nf_out * STRIDE, nf_out_blk);

        // Padding blocks must satisfy period-64 SHA-256 constraints.
        let total_blocks = self.rows / STRIDE;
        for b in (b_nf_out + 1)..total_blocks {
            let _ = fill_sha256_block(&mut trace, self.rows, b * STRIDE, [0u32; 16]);
        }

        Ok(RowMajorMatrix::new(trace, COLS))
    }
}

impl BaseAir<F> for Sha256SpendAir {
    fn width(&self) -> usize {
        COLS
    }
    fn num_public_values(&self) -> usize {
        PV_OUTPUTS + 16 * self.n
    }
    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        // Only columns actually read via `next` in eval():
        let mut cols = Vec::with_capacity(285);
        cols.extend(A_BITS..H_LIMB + 2);
        cols.extend(W_RING..W_RING + 32);
        cols.extend(OUT_HOLD..OUT_HOLD + 16);
        cols.extend(SK..SK + 16);
        cols.extend(CM..CM + 16);
        cols.extend(VALUE..VALUE + 4);
        cols.extend(SUM..SUM + 4);
        cols.push(SIDE);
        cols
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for Sha256SpendAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let local: Vec<AB::Expr> = main.current_slice().iter().map(|&v| v.into()).collect();
        let next: Vec<AB::Expr> = main.next_slice().iter().map(|&v| v.into()).collect();
        let pv: Vec<AB::Expr> = b.public_values().iter().map(|&v| v.into()).collect();
        let per: Vec<AB::Expr> = b.periodic_values().iter().map(|&v| v.into()).collect();

        // 1. Boolean constraints on all bit columns
        for col in (A_BITS..G_BITS + 32)
            .chain(W_CUR..W_S1 + 32)
            .chain(A_CARRY..OUT_CARRY + 12)
            .chain(SUM_CARRY..SIDE + 1)
        {
            b.assert_bool(local[col].clone());
        }

        let a = &local[A_BITS..A_BITS + 32];
        let b_w = &local[B_BITS..B_BITS + 32];
        let c = &local[C_BITS..C_BITS + 32];
        let e = &local[E_BITS..E_BITS + 32];
        let f = &local[F_BITS..F_BITS + 32];
        let g = &local[G_BITS..G_BITS + 32];
        let w_cur = &local[W_CUR..W_CUR + 32];
        let w_s0 = &local[W_S0..W_S0 + 32];
        let w_s1 = &local[W_S1..W_S1 + 32];

        let w_cur_lo = pack16(&w_cur[0..16]);
        let w_cur_hi = pack16(&w_cur[16..32]);

        // 2. Row 0 of every SHA-256 block initializes a..h == IV
        {
            let mut gate = b.when(per[PER_IS_ROW0].clone());
            for i in 0..32 {
                gate.assert_eq(a[i].clone(), AB::Expr::from_u32((IV[0] >> i) & 1));
                gate.assert_eq(b_w[i].clone(), AB::Expr::from_u32((IV[1] >> i) & 1));
                gate.assert_eq(c[i].clone(), AB::Expr::from_u32((IV[2] >> i) & 1));
                gate.assert_eq(e[i].clone(), AB::Expr::from_u32((IV[4] >> i) & 1));
                gate.assert_eq(f[i].clone(), AB::Expr::from_u32((IV[5] >> i) & 1));
                gate.assert_eq(g[i].clone(), AB::Expr::from_u32((IV[6] >> i) & 1));
            }
            gate.assert_eq(local[D_LIMB].clone(), AB::Expr::from_u32(IV[3] & 0xffff));
            gate.assert_eq(local[D_LIMB + 1].clone(), AB::Expr::from_u32(IV[3] >> 16));
            gate.assert_eq(local[H_LIMB].clone(), AB::Expr::from_u32(IV[7] & 0xffff));
            gate.assert_eq(local[H_LIMB + 1].clone(), AB::Expr::from_u32(IV[7] >> 16));
        }

        // 3. Message schedule for t in 16..64
        {
            let (ss0_lo, ss0_hi) = small_sigma0_limbs(w_s0);
            let (ss1_lo, ss1_hi) = small_sigma1_limbs(w_s1);
            let wc_lo = local[W_CARRY].clone() + local[W_CARRY + 1].clone() * AB::Expr::from_u32(2);
            let wc_hi =
                local[W_CARRY + 2].clone() + local[W_CARRY + 3].clone() * AB::Expr::from_u32(2);
            let mut gate = b.when(per[PER_IS_SCHED].clone());
            gate.assert_eq(pack16(&w_s0[0..16]), local[W_RING + 28].clone());
            gate.assert_eq(pack16(&w_s0[16..32]), local[W_RING + 29].clone());
            gate.assert_eq(pack16(&w_s1[0..16]), local[W_RING + 2].clone());
            gate.assert_eq(pack16(&w_s1[16..32]), local[W_RING + 3].clone());
            gate.assert_eq(
                w_cur_lo.clone() + wc_lo.clone() * AB::Expr::from_u64(RADIX16),
                ss1_lo + local[W_RING + 12].clone() + ss0_lo + local[W_RING + 30].clone(),
            );
            gate.assert_eq(
                w_cur_hi.clone() + wc_hi * AB::Expr::from_u64(RADIX16),
                ss1_hi + local[W_RING + 13].clone() + ss0_hi + local[W_RING + 31].clone() + wc_lo,
            );
        }

        // 4. SHA-256 round compression (rows 0..63 normal, row 63 fused with + IV -> OUT_HOLD)
        let (s1_lo, s1_hi) = sigma1_limbs(e);
        let (ch_lo, ch_hi) = ch_limbs(e, f, g);
        let (s0_lo, s0_hi) = sigma0_limbs(a);
        let (maj_lo, maj_hi) = maj_limbs(a, b_w, c);

        let base_lo =
            local[H_LIMB].clone() + s1_lo + ch_lo + per[PER_K_LO].clone() + w_cur_lo.clone();
        let base_hi =
            local[H_LIMB + 1].clone() + s1_hi + ch_hi + per[PER_K_HI].clone() + w_cur_hi.clone();

        let ac_lo = local[A_CARRY].clone()
            + local[A_CARRY + 1].clone() * AB::Expr::from_u32(2)
            + local[A_CARRY + 2].clone() * AB::Expr::from_u32(4);
        let ac_hi = local[A_CARRY + 3].clone()
            + local[A_CARRY + 4].clone() * AB::Expr::from_u32(2)
            + local[A_CARRY + 5].clone() * AB::Expr::from_u32(4);
        let ec_lo = local[E_CARRY].clone()
            + local[E_CARRY + 1].clone() * AB::Expr::from_u32(2)
            + local[E_CARRY + 2].clone() * AB::Expr::from_u32(4);
        let ec_hi = local[E_CARRY + 3].clone()
            + local[E_CARRY + 4].clone() * AB::Expr::from_u32(2)
            + local[E_CARRY + 5].clone() * AB::Expr::from_u32(4);

        let a_next_lo = pack16(&next[A_BITS..A_BITS + 16]);
        let a_next_hi = pack16(&next[A_BITS + 16..A_BITS + 32]);
        let e_next_lo = pack16(&next[E_BITS..E_BITS + 16]);
        let e_next_hi = pack16(&next[E_BITS + 16..E_BITS + 32]);

        let c_lo = pack16(&c[0..16]);
        let c_hi = pack16(&c[16..32]);
        let g_lo = pack16(&g[0..16]);
        let g_hi = pack16(&g[16..32]);

        // Rows 0..63: normal round transition + shift W_RING
        {
            let mut tr = b.when_transition();
            let mut gate = tr.when(per[PER_IS_MID].clone());
            gate.assert_eq(
                e_next_lo + ec_lo.clone() * AB::Expr::from_u64(RADIX16),
                local[D_LIMB].clone() + base_lo.clone(),
            );
            gate.assert_eq(
                e_next_hi + ec_hi.clone() * AB::Expr::from_u64(RADIX16),
                local[D_LIMB + 1].clone() + base_hi.clone() + ec_lo.clone(),
            );
            gate.assert_eq(
                a_next_lo + ac_lo.clone() * AB::Expr::from_u64(RADIX16),
                base_lo.clone() + s0_lo.clone() + maj_lo.clone(),
            );
            gate.assert_eq(
                a_next_hi + ac_hi.clone() * AB::Expr::from_u64(RADIX16),
                base_hi.clone() + s0_hi.clone() + maj_hi.clone() + ac_lo.clone(),
            );
            for i in 0..32 {
                gate.assert_eq(next[B_BITS + i].clone(), a[i].clone());
                gate.assert_eq(next[C_BITS + i].clone(), b_w[i].clone());
                gate.assert_eq(next[F_BITS + i].clone(), e[i].clone());
                gate.assert_eq(next[G_BITS + i].clone(), f[i].clone());
            }
            gate.assert_eq(next[D_LIMB].clone(), c_lo.clone());
            gate.assert_eq(next[D_LIMB + 1].clone(), c_hi.clone());
            gate.assert_eq(next[H_LIMB].clone(), g_lo.clone());
            gate.assert_eq(next[H_LIMB + 1].clone(), g_hi.clone());

            gate.assert_eq(next[W_RING].clone(), w_cur_lo.clone());
            gate.assert_eq(next[W_RING + 1].clone(), w_cur_hi.clone());
            for k in 1..16 {
                gate.assert_eq(
                    next[W_RING + 2 * k].clone(),
                    local[W_RING + 2 * (k - 1)].clone(),
                );
                gate.assert_eq(
                    next[W_RING + 2 * k + 1].clone(),
                    local[W_RING + 2 * (k - 1) + 1].clone(),
                );
            }
        }

        // Row 63: fused round 63 + IV -> next[OUT_HOLD]
        {
            let a_lo = pack16(&a[0..16]);
            let a_hi = pack16(&a[16..32]);
            let b_lo = pack16(&b_w[0..16]);
            let b_hi = pack16(&b_w[16..32]);
            let e_lo = pack16(&e[0..16]);
            let e_hi = pack16(&e[16..32]);
            let f_lo = pack16(&f[0..16]);
            let f_hi = pack16(&f[16..32]);
            let mut tr = b.when_transition();
            let mut gate = tr.when(per[PER_IS_LAST].clone());

            gate.assert_eq(
                next[OUT_HOLD].clone() + ac_lo.clone() * AB::Expr::from_u64(RADIX16),
                AB::Expr::from_u32(IV[0] & 0xffff) + base_lo.clone() + s0_lo + maj_lo,
            );
            gate.assert_eq(
                next[OUT_HOLD + 1].clone() + ac_hi * AB::Expr::from_u64(RADIX16),
                AB::Expr::from_u32(IV[0] >> 16) + base_hi.clone() + s0_hi + maj_hi + ac_lo,
            );
            gate.assert_eq(
                next[OUT_HOLD + 8].clone() + ec_lo.clone() * AB::Expr::from_u64(RADIX16),
                AB::Expr::from_u32(IV[4] & 0xffff) + local[D_LIMB].clone() + base_lo,
            );
            gate.assert_eq(
                next[OUT_HOLD + 9].clone() + ec_hi * AB::Expr::from_u64(RADIX16),
                AB::Expr::from_u32(IV[4] >> 16) + local[D_LIMB + 1].clone() + base_hi + ec_lo,
            );

            let others = [
                (1usize, IV[1], a_lo, a_hi),
                (2usize, IV[2], b_lo, b_hi),
                (3usize, IV[3], c_lo, c_hi),
                (5usize, IV[5], e_lo, e_hi),
                (6usize, IV[6], f_lo, f_hi),
                (7usize, IV[7], g_lo, g_hi),
            ];
            for (c_idx, (word_idx, iv_w, w_lo, w_hi)) in others.into_iter().enumerate() {
                let oc_lo = local[OUT_CARRY + 2 * c_idx].clone();
                let oc_hi = local[OUT_CARRY + 2 * c_idx + 1].clone();
                gate.assert_eq(
                    next[OUT_HOLD + 2 * word_idx].clone()
                        + oc_lo.clone() * AB::Expr::from_u64(RADIX16),
                    AB::Expr::from_u32(iv_w & 0xffff) + w_lo,
                );
                gate.assert_eq(
                    next[OUT_HOLD + 2 * word_idx + 1].clone() + oc_hi * AB::Expr::from_u64(RADIX16),
                    AB::Expr::from_u32(iv_w >> 16) + w_hi + oc_lo,
                );
            }
        }

        // 5. Register holds
        for i in 0..16 {
            b.when_transition()
                .when(per[PER_HOLD_OUT].clone())
                .assert_eq(next[OUT_HOLD + i].clone(), local[OUT_HOLD + i].clone());
            b.when_transition()
                .when(per[PER_HOLD_SK].clone())
                .assert_eq(next[SK + i].clone(), local[SK + i].clone());
            b.when_transition()
                .when(per[PER_HOLD_CM].clone())
                .assert_eq(next[CM + i].clone(), local[CM + i].clone());
        }
        for i in 0..4 {
            b.when_transition()
                .when(per[PER_HOLD_VAL].clone())
                .assert_eq(next[VALUE + i].clone(), local[VALUE + i].clone());
        }
        b.when_transition()
            .when(per[PER_HOLD_SIDE].clone())
            .assert_eq(next[SIDE].clone(), local[SIDE].clone());

        // 6. Protocol wiring (word-by-word across rows 0..16 of each block)
        // Note headers: [TAG_NOTE, (VAL0,VAL1), (VAL2,VAL3), (ASSET,0), 0, 0, 0, 0]
        {
            let mut h_gate = b.when(per[PER_HEADER].clone());
            h_gate
                .when(per[PER_WORD_L].clone())
                .assert_eq(w_cur_lo.clone(), AB::Expr::from_u32(TAG_NOTE));
            h_gate
                .when(per[PER_WORD_L].clone())
                .assert_zero(w_cur_hi.clone());

            h_gate
                .when(per[PER_WORD_L + 1].clone())
                .assert_eq(w_cur_lo.clone(), local[VALUE].clone());
            h_gate
                .when(per[PER_WORD_L + 1].clone())
                .assert_eq(w_cur_hi.clone(), local[VALUE + 1].clone());

            h_gate
                .when(per[PER_WORD_L + 2].clone())
                .assert_eq(w_cur_lo.clone(), local[VALUE + 2].clone());
            h_gate
                .when(per[PER_WORD_L + 2].clone())
                .assert_eq(w_cur_hi.clone(), local[VALUE + 3].clone());
            for bit in 20..32 {
                h_gate
                    .when(per[PER_WORD_L + 2].clone())
                    .assert_zero(w_cur[bit].clone());
            }

            h_gate
                .when(per[PER_WORD_L + 3].clone())
                .assert_eq(w_cur_lo.clone(), pv[PV_ASSET].clone());
            h_gate
                .when(per[PER_WORD_L + 3].clone())
                .assert_zero(w_cur_hi.clone());

            for k in 4..8 {
                h_gate
                    .when(per[PER_WORD_L + k].clone())
                    .assert_zero(w_cur_lo.clone());
                h_gate
                    .when(per[PER_WORD_L + k].clone())
                    .assert_zero(w_cur_hi.clone());
            }
        }

        // OWNER tag + SUM == VALUE check
        for i in 0..4 {
            b.when(per[PER_OWNER].clone())
                .assert_eq(local[SUM + i].clone(), local[VALUE + i].clone());
        }
        {
            let mut og = b.when(per[PER_OWNER_TAG].clone());
            og.when(per[PER_WORD_L].clone())
                .assert_eq(w_cur_lo.clone(), AB::Expr::from_u32(TAG_OWNER));
            og.when(per[PER_WORD_L].clone())
                .assert_zero(w_cur_hi.clone());
            for k in 1..8 {
                og.when(per[PER_WORD_L + k].clone())
                    .assert_zero(w_cur_lo.clone());
                og.when(per[PER_WORD_L + k].clone())
                    .assert_zero(w_cur_hi.clone());
            }
        }
        // NF_IN tag
        {
            let mut ng = b.when(per[PER_NF_TAG].clone());
            ng.when(per[PER_WORD_L].clone())
                .assert_eq(w_cur_lo.clone(), AB::Expr::from_u32(TAG_NULLIFIER));
            ng.when(per[PER_WORD_L].clone())
                .assert_zero(w_cur_hi.clone());
            for k in 1..8 {
                ng.when(per[PER_WORD_L + k].clone())
                    .assert_zero(w_cur_lo.clone());
                ng.when(per[PER_WORD_L + k].clone())
                    .assert_zero(w_cur_hi.clone());
            }
        }

        // Feed SK, CM, OUT_HOLD left/right, and Merkle left/right into W_CUR on rows 0..16
        let side = local[SIDE].clone();
        for k in 0..8 {
            b.when(per[PER_OWNER_SK].clone())
                .when(per[PER_WORD_R + k].clone())
                .assert_eq(w_cur_lo.clone(), local[SK + 2 * k].clone());
            b.when(per[PER_OWNER_SK].clone())
                .when(per[PER_WORD_R + k].clone())
                .assert_eq(w_cur_hi.clone(), local[SK + 2 * k + 1].clone());

            b.when(per[PER_NF_CM].clone())
                .when(per[PER_WORD_R + k].clone())
                .assert_eq(w_cur_lo.clone(), local[CM + 2 * k].clone());
            b.when(per[PER_NF_CM].clone())
                .when(per[PER_WORD_R + k].clone())
                .assert_eq(w_cur_hi.clone(), local[CM + 2 * k + 1].clone());

            b.when(per[PER_CHAIN_LEFT].clone())
                .when(per[PER_WORD_L + k].clone())
                .assert_eq(w_cur_lo.clone(), local[OUT_HOLD + 2 * k].clone());
            b.when(per[PER_CHAIN_LEFT].clone())
                .when(per[PER_WORD_L + k].clone())
                .assert_eq(w_cur_hi.clone(), local[OUT_HOLD + 2 * k + 1].clone());

            b.when(per[PER_CHAIN_RIGHT].clone())
                .when(per[PER_WORD_R + k].clone())
                .assert_eq(w_cur_lo.clone(), local[OUT_HOLD + 2 * k].clone());
            b.when(per[PER_CHAIN_RIGHT].clone())
                .when(per[PER_WORD_R + k].clone())
                .assert_eq(w_cur_hi.clone(), local[OUT_HOLD + 2 * k + 1].clone());

            // Merkle: when SIDE == 0, left half == OUT_HOLD; when SIDE == 1, right half == OUT_HOLD.
            b.when(per[PER_MERKLE_L].clone())
                .when(per[PER_WORD_L + k].clone())
                .assert_zero(
                    (AB::Expr::ONE - side.clone())
                        * (w_cur_lo.clone() - local[OUT_HOLD + 2 * k].clone()),
                );
            b.when(per[PER_MERKLE_L].clone())
                .when(per[PER_WORD_L + k].clone())
                .assert_zero(
                    (AB::Expr::ONE - side.clone())
                        * (w_cur_hi.clone() - local[OUT_HOLD + 2 * k + 1].clone()),
                );
            b.when(per[PER_MERKLE_R].clone())
                .when(per[PER_WORD_R + k].clone())
                .assert_zero(side.clone() * (w_cur_lo.clone() - local[OUT_HOLD + 2 * k].clone()));
            b.when(per[PER_MERKLE_R].clone())
                .when(per[PER_WORD_R + k].clone())
                .assert_zero(
                    side.clone() * (w_cur_hi.clone() - local[OUT_HOLD + 2 * k + 1].clone()),
                );
        }

        // Latch CM, verify public ROOT, NF, and OUTPUTS against OUT_HOLD
        for i in 0..16 {
            b.when(per[PER_LATCH_CM].clone())
                .assert_eq(local[OUT_HOLD + i].clone(), local[CM + i].clone());
            b.when(per[PER_ANCHOR].clone())
                .assert_eq(local[OUT_HOLD + i].clone(), pv[PV_ROOT + i].clone());
            b.when(per[PER_NF_END].clone())
                .assert_eq(local[OUT_HOLD + i].clone(), pv[PV_NF + i].clone());
        }
        for j in 0..self.n {
            for i in 0..16 {
                b.when(per[PER_OUTPUT + j].clone()).assert_eq(
                    local[OUT_HOLD + i].clone(),
                    pv[PV_OUTPUTS + 16 * j + i].clone(),
                );
            }
        }

        // 7. 52-bit SUM range check on row 0 of blocks 0..=n (reusing W_S0 & W_S1)
        {
            let mut sg = b.when(per[PER_SUM_RANGE].clone());
            sg.assert_eq(pack16(&w_s0[0..16]), local[SUM].clone());
            sg.assert_eq(pack16(&w_s0[16..32]), local[SUM + 1].clone());
            sg.assert_eq(pack16(&w_s1[0..16]), local[SUM + 2].clone());
            sg.assert_eq(pack16(&w_s1[16..32]), local[SUM + 3].clone());
            for bit in 20..32 {
                sg.assert_zero(w_s1[bit].clone());
            }
        }

        // 8. Exact 4-limb running-sum conservation
        let add = per[PER_ADD].clone();
        for k in 0..3 {
            b.assert_zero((AB::Expr::ONE - add.clone()) * local[SUM_CARRY + k].clone());
        }
        for i in 0..4 {
            b.when_first_row()
                .assert_eq(local[SUM + i].clone(), pv[PV_EXIT_TOTAL + i].clone());
            let c_in = if i == 0 {
                AB::Expr::ZERO
            } else {
                local[SUM_CARRY + i - 1].clone()
            };
            let c_out = if i < 3 {
                local[SUM_CARRY + i].clone() * AB::Expr::from_u64(RADIX16)
            } else {
                AB::Expr::ZERO
            };
            b.when_transition().assert_eq(
                next[SUM + i].clone() + c_out,
                local[SUM + i].clone() + add.clone() * local[VALUE + i].clone() + c_in,
            );
        }
    }
}

fn public(root: &Digest, s: &Sha256Spend, memo_hash: &Hash) -> Result<Vec<F>> {
    let exit_total = s
        .fee
        .checked_add(s.payout_sats)
        .context("exit total overflow")?;
    let mut pv = Vec::with_capacity(PV_OUTPUTS + 16 * s.commitments.len());
    pv.extend(digest_to_limbs16(root));
    pv.extend(digest_to_limbs16(&s.nullifier));
    pv.push(F::from_u32(ASSET));
    pv.extend(limbs4(exit_total)?);
    pv.extend(limbs4(s.fee)?);
    pv.extend(limbs4(s.payout_sats)?);
    pv.extend(digest_to_limbs16(&s.payout_recipient));
    pv.extend(digest_to_limbs16(memo_hash));
    for cm in &s.commitments {
        pv.extend(digest_to_limbs16(cm));
    }
    Ok(pv)
}

pub fn security_report(num_outputs: usize) -> Result<SecurityBits> {
    security_report_with(SHA256_V1_PARAMS, num_outputs)
}

pub fn security_report_with(params: FriSettings, num_outputs: usize) -> Result<SecurityBits> {
    let air = Sha256SpendAir::new(num_outputs)?;
    Ok(security(&air, params, air.rows.ilog2() as usize))
}

pub fn prove(
    root: &Digest,
    s: &Sha256Spend,
    memo_hash: &Hash,
    input: &InputNote,
    outputs: &[OutputNote],
    entropy: &[u8; PROVER_ENTROPY_BYTES],
) -> Result<Vec<u8>> {
    prove_with(
        SHA256_V1_PARAMS,
        root,
        s,
        memo_hash,
        input,
        outputs,
        entropy,
    )
}

pub fn prove_with(
    params: FriSettings,
    root: &Digest,
    s: &Sha256Spend,
    memo_hash: &Hash,
    input: &InputNote,
    outputs: &[OutputNote],
    entropy: &[u8; PROVER_ENTROPY_BYTES],
) -> Result<Vec<u8>> {
    let air = Sha256SpendAir::new(outputs.len())?;
    let bounds = security(&air, params, air.rows.ilog2() as usize);
    ensure!(
        bounds.conjectured >= 128,
        "FRI conjectured bound {} bits",
        bounds.conjectured
    );
    let exit_total = s
        .fee
        .checked_add(s.payout_sats)
        .context("exit total overflow")?;
    let trace = air.trace(input, outputs, exit_total)?;
    let p = p3_uni_stark::prove(
        &config(params, entropy),
        &air,
        trace,
        &public(root, s, memo_hash)?,
    )
    .map_err(|e| anyhow::anyhow!("sha256 spend prover: {e:?}"))?;
    encode_proof(&p)
}

pub fn verify(root: &Digest, s: &Sha256Spend, memo_hash: &Hash, bytes: &[u8]) -> Result<()> {
    verify_with(SHA256_V1_PARAMS, root, s, memo_hash, bytes)
}

pub fn verify_with(
    params: FriSettings,
    root: &Digest,
    s: &Sha256Spend,
    memo_hash: &Hash,
    bytes: &[u8],
) -> Result<()> {
    let air = Sha256SpendAir::new(s.commitments.len())?;
    let p = decode_proof(bytes, MAX_PROOF_BYTES, air.rows)?;
    p3_uni_stark::verify(
        &config(params, &[0; PROVER_ENTROPY_BYTES]),
        &air,
        &p,
        &public(root, s, memo_hash)?,
    )
    .map_err(|_| anyhow::anyhow!("invalid sha256 spend proof"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256_hash::{PathStep, ZERO_DIGEST, compress};

    #[test]
    fn pure_sha256_stark_proves_verifies_and_rejects_tampering_and_overspend() -> Result<()> {
        let sk = [0x11u8; 32];
        let owner = sha256_hash::owner(&sk);
        let blinding = [0x22u8; 32];
        let input_cm = sha256_hash::commitment(10_000, ASSET, &owner, &blinding)?;

        // Build a 20-level SHA-256 Merkle tree with input_cm at index 0.
        let mut empty = [ZERO_DIGEST; TREE_DEPTH + 1];
        for i in 0..TREE_DEPTH {
            empty[i + 1] = compress(&empty[i], &empty[i]);
        }
        let path: Vec<PathStep> = (0..TREE_DEPTH)
            .map(|d| PathStep {
                sibling: empty[d],
                right: false,
            })
            .collect();
        let mut root = input_cm;
        for step in &path {
            root = sha256_hash::merkle_step(&root, step);
        }

        let input = InputNote {
            value: 10_000,
            sk,
            blinding,
            path,
        };
        let outputs = vec![
            OutputNote {
                value: 7_000,
                owner: [0x33u8; 32],
                blinding: [0x44u8; 32],
            },
            OutputNote {
                value: 3_000,
                owner,
                blinding: [0x55u8; 32],
            },
        ];
        let commitments = outputs
            .iter()
            .map(|o| sha256_hash::commitment(o.value, ASSET, &o.owner, &o.blinding))
            .collect::<Result<Vec<_>>>()?;
        let spend = Sha256Spend {
            anchor: 1,
            nullifier: sha256_hash::nullifier(&input_cm, &sk),
            fee: 0,
            payout_sats: 0,
            payout_recipient: [0u8; 32],
            commitments,
        };
        let memo_hash = [7u8; 32];
        let entropy = [9u8; PROVER_ENTROPY_BYTES];
        let t0 = std::time::Instant::now();
        let proof = prove(&root, &spend, &memo_hash, &input, &outputs, &entropy)?;
        let elapsed = t0.elapsed();
        let sec = security_report(outputs.len())?;
        eprintln!(
            "PURE SHA-256 2-output STARK: {} bytes (~{} vB), {:?} (proven={} bits, conjectured={} bits)",
            proof.len(),
            proof.len() / 4,
            elapsed,
            sec.proven,
            sec.conjectured
        );
        verify(&root, &spend, &memo_hash, &proof)?;

        // Statement tampering rejected
        let mut bad_memo = memo_hash;
        bad_memo[0] ^= 1;
        ensure!(verify(&root, &spend, &bad_memo, &proof).is_err());

        let mut bad_out = spend.clone();
        bad_out.commitments[0][0] ^= 1;
        ensure!(verify(&root, &bad_out, &memo_hash, &proof).is_err());

        // Overspend rejected at both trace and AIR
        let air = Sha256SpendAir::new(outputs.len())?;
        let mut overspent = outputs.clone();
        overspent[0].value += 1;
        ensure!(air.trace(&input, &overspent, 0).is_err());

        let mut forged = air.trace(&input, &outputs, 0)?;
        for row in 0..STRIDE {
            forged.values[row * COLS + VALUE] += F::ONE;
        }
        let forged_ok = p3_uni_stark::prove(
            &config(SHA256_V1_PARAMS, &entropy),
            &air,
            forged,
            &public(&root, &spend, &memo_hash)?,
        )
        .ok()
        .and_then(|p| {
            p3_uni_stark::verify(
                &config(SHA256_V1_PARAMS, &[0; PROVER_ENTROPY_BYTES]),
                &air,
                &p,
                &public(&root, &spend, &memo_hash).ok()?,
            )
            .ok()
        });
        ensure!(forged_ok.is_none(), "SHA-256 AIR accepted forged value");

        // Zero-change unilateral exit
        let exit = Sha256Spend {
            anchor: 1,
            nullifier: sha256_hash::nullifier(&input_cm, &sk),
            fee: 1_000,
            payout_sats: 9_000,
            payout_recipient: [42u8; 32],
            commitments: vec![],
        };
        let exit_proof = prove(&root, &exit, &memo_hash, &input, &[], &entropy)?;
        eprintln!(
            "PURE SHA-256 0-change exit STARK: {} bytes (~{} vB)",
            exit_proof.len(),
            exit_proof.len() / 4
        );
        verify(&root, &exit, &memo_hash, &exit_proof)?;
        let mut redirected = exit.clone();
        redirected.payout_recipient[0] ^= 1;
        ensure!(verify(&root, &redirected, &memo_hash, &exit_proof).is_err());

        // Interchangeable V2 verifier on the exact same SHA-256 note/root:
        let t_v2 = std::time::Instant::now();
        let v2_proof = prove_with(
            SHA256_V2_PARAMS,
            &root,
            &spend,
            &memo_hash,
            &input,
            &outputs,
            &entropy,
        )?;
        let v2_elapsed = t_v2.elapsed();
        let sec_v2 = security_report_with(SHA256_V2_PARAMS, outputs.len())?;
        eprintln!(
            "PURE SHA-256 V2 2-output STARK: {} bytes (~{} vB), {:?} (proven={} bits, conjectured={} bits)",
            v2_proof.len(),
            v2_proof.len() / 4,
            v2_elapsed,
            sec_v2.proven,
            sec_v2.conjectured
        );
        verify_with(SHA256_V2_PARAMS, &root, &spend, &memo_hash, &v2_proof)?;
        // Cross-verifier proof mismatch must be rejected.
        ensure!(verify_with(SHA256_V1_PARAMS, &root, &spend, &memo_hash, &v2_proof).is_err());
        ensure!(verify_with(SHA256_V2_PARAMS, &root, &spend, &memo_hash, &proof).is_err());
        Ok(())
    }
}
