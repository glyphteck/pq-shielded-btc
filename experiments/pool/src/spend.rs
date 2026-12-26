//! Unified compact Poseidon2-16 STARK for both private transfers (1..=64 outputs)
//! and custodian-free unilateral withdrawals (0..=1 change note + payout + fee).
//!
//! Layout: 16 rows per Poseidon2-16 hash (4 initial full rounds, 5 rows x 4 packed
//! partial rounds, 4 final full rounds, Davies-Meyer feed-forward, output & chain).
//! Width: 57 columns (vs 199 columns for width-24 Poseidon1).
use crate::{
    ASSET, Hash, MAX_OUTPUTS, Spend,
    hash::{
        self, DIGEST_ELEMS as D, Digest, F, InputNote, MAX_VALUE, OutputNote, RADIX, TAG_NOTE,
        TAG_NULLIFIER, TAG_OWNER, TREE_DEPTH, WIDTH, bytes_to_limbs16, limbs,
    },
    stark::{
        PARAMS, PROVER_ENTROPY_BYTES, SecurityBits, config, decode_proof, encode_proof,
        rows_for_zk, security,
    },
};
use anyhow::{Context, Result, ensure};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use std::borrow::Cow;

const STRIDE: usize = 16;
const INPUT_BLOCKS: usize = 5 + TREE_DEPTH; // OWNER, HIDDEN, INPUT_CM, TREE_DEPTH*MERKLE, NF_IN, NF_OUT
const MAX_PROOF_BYTES: usize = 128 * 1024;

// --- Trace columns (57 total) ---
const STATE: usize = 0; // 0..16
const FEED: usize = STATE + WIDTH; // 16..24 (Davies-Meyer left input)
const P_MID: usize = FEED + D; // 24..27 (3 intermediate partial S-box outputs)
const SK: usize = P_MID + 3; // 27..35
const CM: usize = SK + D; // 35..43
const VALUE: usize = CM + D; // 43..45 (2 x 26-bit limbs)
const SUM: usize = VALUE + 2; // 45..47 (2 x 26-bit limbs)
const ACC: usize = SUM + 2; // 47 (range-check accumulator)
const CARRY: usize = ACC + 1; // 48
const SIDE: usize = CARRY + 1; // 49
const BITS: usize = SIDE + 1; // 50..57 (7 bits per row x 4 rows = 26 bits)
const COLS: usize = BITS + 7; // 57

const _: () = assert!(COLS == 57);
const _: () = assert!(2 * RADIX < 0x7f00_0001 && RADIX * RADIX > 2_100_000_000_000_000);

// --- Public values layout ---
const PV_ROOT: usize = 0;
const PV_NF: usize = PV_ROOT + D;
const PV_ASSET: usize = PV_NF + D;
const PV_EXIT_TOTAL: usize = PV_ASSET + 1; // fee + payout_sats (2 limbs)
const PV_FEE: usize = PV_EXIT_TOTAL + 2; // 2 limbs (bound into transcript)
const PV_PAYOUT_SATS: usize = PV_FEE + 2; // 2 limbs (bound into transcript)
const PV_PAYOUT_RECIPIENT: usize = PV_PAYOUT_SATS + 2; // 16 x 16-bit limbs (32 bytes)
const PV_MEMO_HASH: usize = PV_PAYOUT_RECIPIENT + 16; // 16 x 16-bit limbs (32 bytes)
const PV_OUTPUTS: usize = PV_MEMO_HASH + 16; // D * n elements

// --- Periodic columns ---
// Period-16 Poseidon2 schedule + round constants:
const PER_IS_HASH_START: usize = 0;
const PER_IS_INIT0: usize = 1;
const PER_IS_FULL: usize = 2;
const PER_IS_PARTIAL4: usize = 3;
const PER_IS_FEED: usize = 4;
const PER_IS_COPY_OUT: usize = 5;
const PER_HOLD_FEED: usize = 6;
const PER_RC: usize = 7; // 7..23 (16 round constants)
// Period-4 range-check schedule:
const PER_R_START: usize = PER_RC + WIDTH; // 23
const PER_R_STEP: usize = 24;
const PER_R_SHIFT: usize = 25;
const PER_R_TOP: usize = 26;
// Full-trace selectors:
const PER_R_END: usize = 27; // 27..31 (4 limbs: VALUE[0], VALUE[1], SUM[0], SUM[1])
const PER_HOLD_VAL: usize = 31;
const PER_HOLD_SK: usize = 32;
const PER_HOLD_CM: usize = 33;
const PER_ADD: usize = 34;
const PER_HEADER: usize = 35;
const PER_OWNER: usize = 36;
const PER_LATCH_CM: usize = 37;
const PER_CHAIN_LEFT: usize = 38;
const PER_CHAIN_RIGHT: usize = 39;
const PER_MERKLE: usize = 40;
const PER_ANCHOR: usize = 41;
const PER_NF_IN: usize = 42;
const PER_NF_KEY: usize = 43;
const PER_NF_END: usize = 44;
const PER_OUTPUT: usize = 45; // 45..45+n

const CHECKED_COLS: [usize; 4] = [VALUE, VALUE + 1, SUM, SUM + 1];

#[inline]
fn cube<E: PrimeCharacteristicRing + Clone>(x: E) -> E {
    let x2 = x.clone() * x.clone();
    x2 * x
}

fn fill_poseidon2_block(trace: &mut [F], start_row: usize, input: [F; WIDTH]) -> Digest {
    let mut state = input;
    let feed: Digest = input[..D].try_into().unwrap();

    // Row 0: input state; transition applies initial external MDS + full round 0.
    {
        let r = &mut trace[start_row * COLS..(start_row + 1) * COLS];
        r[STATE..STATE + WIDTH].copy_from_slice(&state);
        r[FEED..FEED + D].copy_from_slice(&feed);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
    for (s, &rc) in state
        .iter_mut()
        .zip(&KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL[0])
    {
        *s = cube(*s + rc);
    }
    GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);

    // Rows 1..4: initial full rounds 1..4.
    for round in 1..4 {
        let row = start_row + round;
        let r = &mut trace[row * COLS..(row + 1) * COLS];
        r[STATE..STATE + WIDTH].copy_from_slice(&state);
        r[FEED..FEED + D].copy_from_slice(&feed);
        for (s, &rc) in state
            .iter_mut()
            .zip(&KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL[round])
        {
            *s = cube(*s + rc);
        }
        GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
    }

    // Rows 4..9: 5 rows x 4 packed partial rounds = 20 partial rounds.
    for group in 0..5 {
        let row = start_row + 4 + group;
        let r = &mut trace[row * COLS..(row + 1) * COLS];
        r[STATE..STATE + WIDTH].copy_from_slice(&state);
        r[FEED..FEED + D].copy_from_slice(&feed);
        let mut mids = [F::ZERO; 3];
        for step in 0..4 {
            let rc = KOALABEAR_POSEIDON2_RC_16_INTERNAL[4 * group + step];
            let y = cube(state[0] + rc);
            if step < 3 {
                mids[step] = y;
            }
            state[0] = y;
            GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut state);
        }
        r[P_MID..P_MID + 3].copy_from_slice(&mids);
    }

    // Rows 9..13: 4 terminal full rounds.
    for round in 0..4 {
        let row = start_row + 9 + round;
        let r = &mut trace[row * COLS..(row + 1) * COLS];
        r[STATE..STATE + WIDTH].copy_from_slice(&state);
        r[FEED..FEED + D].copy_from_slice(&feed);
        for (s, &rc) in state
            .iter_mut()
            .zip(&KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL[round])
        {
            *s = cube(*s + rc);
        }
        GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut state);
    }

    // Row 13: raw permutation output; transition applies Davies-Meyer feed-forward.
    {
        let r = &mut trace[(start_row + 13) * COLS..(start_row + 14) * COLS];
        r[STATE..STATE + WIDTH].copy_from_slice(&state);
        r[FEED..FEED + D].copy_from_slice(&feed);
    }
    let out: Digest = core::array::from_fn(|i| state[i] + feed[i]);

    // Rows 14 and 15 hold the final digest in STATE[0..8].
    for off in [14, 15] {
        let r = &mut trace[(start_row + off) * COLS..(start_row + off + 1) * COLS];
        r[STATE..STATE + D].copy_from_slice(&out);
    }
    out
}

fn fill_range_block(trace: &mut [F], start_row: usize, value: u64, sum: u64) -> Result<()> {
    let val_limbs = limbs(value)?;
    let sum_limbs = limbs(sum)?;
    let targets = [val_limbs[0], val_limbs[1], sum_limbs[0], sum_limbs[1]];
    for off in 0..STRIDE {
        let r = &mut trace[(start_row + off) * COLS..(start_row + off + 1) * COLS];
        r[VALUE..VALUE + 2].copy_from_slice(&val_limbs);
        r[SUM..SUM + 2].copy_from_slice(&sum_limbs);
    }
    for (limb_idx, &target) in targets.iter().enumerate() {
        let raw = target.as_canonical_u32();
        let mut acc = F::ZERO;
        let shifts = [1u32, 1 << 7, 1 << 14, 1 << 21];
        for step in 0..4 {
            let row = start_row + 4 * limb_idx + step;
            let r = &mut trace[row * COLS..(row + 1) * COLS];
            r[ACC] = acc;
            let width = if step < 3 { 7 } else { 5 };
            let mut chunk = 0u32;
            for b in 0..width {
                let bit = (raw >> (7 * step + b)) & 1;
                r[BITS + b] = F::from_u32(bit);
                chunk |= bit << b;
            }
            if step < 3 {
                acc += F::from_u32(chunk * shifts[step]);
            }
        }
    }
    Ok(())
}

pub(crate) struct SpendAir {
    n: usize,
    pub(crate) rows: usize,
    periodic: Vec<Vec<F>>,
}

impl SpendAir {
    pub(crate) fn new(n: usize) -> Result<Self> {
        ensure!(n <= MAX_OUTPUTS, "too many outputs");
        let total_blocks = n + INPUT_BLOCKS;
        let rows = (total_blocks * STRIDE)
            .next_power_of_two()
            .max(rows_for_zk(PARAMS.num_queries));
        let mut p = Vec::with_capacity(PER_OUTPUT + n);

        // Period-16 Poseidon2 selectors
        let mut is_hash_start = vec![F::ZERO; STRIDE];
        is_hash_start[0] = F::ONE;
        p.push(is_hash_start);

        let mut is_init0 = vec![F::ZERO; STRIDE];
        is_init0[0] = F::ONE;
        p.push(is_init0);

        let mut is_full = vec![F::ZERO; STRIDE];
        for r in [1, 2, 3, 9, 10, 11, 12] {
            is_full[r] = F::ONE;
        }
        p.push(is_full);

        let mut is_partial4 = vec![F::ZERO; STRIDE];
        for r in 4..9 {
            is_partial4[r] = F::ONE;
        }
        p.push(is_partial4);

        let mut is_feed = vec![F::ZERO; STRIDE];
        is_feed[13] = F::ONE;
        p.push(is_feed);

        let mut is_copy_out = vec![F::ZERO; STRIDE];
        is_copy_out[14] = F::ONE;
        p.push(is_copy_out);

        let mut hold_feed = vec![F::ZERO; STRIDE];
        hold_feed[0..13].fill(F::ONE);
        p.push(hold_feed);

        // 16 period-16 round-constant columns
        for lane in 0..WIDTH {
            let mut col = vec![F::ZERO; STRIDE];
            for r in 0..4 {
                col[r] = KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL[r][lane];
            }
            if lane < 4 {
                for g in 0..5 {
                    col[4 + g] = KOALABEAR_POSEIDON2_RC_16_INTERNAL[4 * g + lane];
                }
            }
            for r in 0..4 {
                col[9 + r] = KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL[r][lane];
            }
            p.push(col);
        }

        // Period-4 range-check columns
        p.push(vec![F::ONE, F::ZERO, F::ZERO, F::ZERO]); // R_START
        p.push(vec![F::ONE, F::ONE, F::ONE, F::ZERO]); // R_STEP
        p.push(vec![
            F::ONE,
            F::from_u32(1 << 7),
            F::from_u32(1 << 14),
            F::ZERO,
        ]); // R_SHIFT
        p.push(vec![F::ZERO, F::ZERO, F::ZERO, F::ONE]); // R_TOP

        // Full-trace selectors
        let mut r_end = [
            vec![F::ZERO; rows],
            vec![F::ZERO; rows],
            vec![F::ZERO; rows],
            vec![F::ZERO; rows],
        ];
        let mut hold_val = vec![F::ZERO; rows];
        let mut hold_sk = vec![F::ZERO; rows];
        let mut hold_cm = vec![F::ZERO; rows];
        let mut add = vec![F::ZERO; rows];
        let mut header = vec![F::ZERO; rows];
        let mut owner = vec![F::ZERO; rows];
        let mut latch_cm = vec![F::ZERO; rows];
        let mut chain_left = vec![F::ZERO; rows];
        let mut chain_right = vec![F::ZERO; rows];
        let mut merkle = vec![F::ZERO; rows];
        let mut anchor = vec![F::ZERO; rows];
        let mut nf_in = vec![F::ZERO; rows];
        let mut nf_key = vec![F::ZERO; rows];
        let mut nf_end = vec![F::ZERO; rows];
        let mut outputs = vec![vec![F::ZERO; rows]; n];

        for j in 0..=n {
            let start = j * STRIDE;
            for k in 0..4 {
                r_end[k][start + 4 * k + 3] = F::ONE;
            }
        }
        for j in 0..n {
            let start = j * STRIDE;
            hold_val[start..start + STRIDE - 1].fill(F::ONE);
            header[start] = F::ONE;
            outputs[j][start + 14] = F::ONE;
            add[start + 15] = F::ONE;
        }

        let b_owner = n;
        let b_hidden = n + 1;
        let b_cm = n + 2;
        let b_merkle0 = n + 3;
        let b_root = b_merkle0 + TREE_DEPTH - 1;
        let b_nf_in = b_root + 1;
        let b_nf_out = b_nf_in + 1;

        owner[b_owner * STRIDE] = F::ONE;
        hold_val[b_owner * STRIDE..b_cm * STRIDE + STRIDE - 1].fill(F::ONE);
        hold_sk[b_owner * STRIDE..b_nf_out * STRIDE + 14].fill(F::ONE);
        chain_left[b_owner * STRIDE + 15] = F::ONE;

        chain_right[b_hidden * STRIDE + 15] = F::ONE;

        header[b_cm * STRIDE] = F::ONE;
        latch_cm[b_cm * STRIDE + 14] = F::ONE;
        hold_cm[b_cm * STRIDE + 14..b_nf_in * STRIDE + 14].fill(F::ONE);
        merkle[b_cm * STRIDE + 15] = F::ONE;

        for i in 0..TREE_DEPTH - 1 {
            merkle[(b_merkle0 + i) * STRIDE + 15] = F::ONE;
        }
        anchor[b_root * STRIDE + 14] = F::ONE;

        nf_in[b_nf_in * STRIDE] = F::ONE;
        chain_left[b_nf_in * STRIDE + 15] = F::ONE;

        nf_key[b_nf_out * STRIDE] = F::ONE;
        nf_end[b_nf_out * STRIDE + 14] = F::ONE;

        p.extend(r_end);
        p.push(hold_val);
        p.push(hold_sk);
        p.push(hold_cm);
        p.push(add);
        p.push(header);
        p.push(owner);
        p.push(latch_cm);
        p.push(chain_left);
        p.push(chain_right);
        p.push(merkle);
        p.push(anchor);
        p.push(nf_in);
        p.push(nf_key);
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

        // Output blocks 0..n
        for (j, o) in outputs.iter().enumerate() {
            ensure!(o.value <= MAX_VALUE, "output value out of range");
            let start = j * STRIDE;
            let hdr = hash::note_header(o.value, ASSET)?;
            let hid = hash::hidden_owner(&o.owner, &o.blinding);
            let mut block_in = [F::ZERO; WIDTH];
            block_in[..D].copy_from_slice(&hdr);
            block_in[D..].copy_from_slice(&hid);
            let _ = fill_poseidon2_block(&mut trace, start, block_in);
            fill_range_block(&mut trace, start, o.value, sum)?;
            let carry = (sum % RADIX) + (o.value % RADIX) >= RADIX;
            trace[(start + 15) * COLS + CARRY] = F::from_bool(carry);
            sum = sum.checked_add(o.value).context("sum overflow")?;
        }
        ensure!(input.value == sum, "value not conserved");

        let b_owner = self.n;
        let b_hidden = self.n + 1;
        let b_cm = self.n + 2;
        let b_merkle0 = self.n + 3;
        let b_nf_in = b_merkle0 + TREE_DEPTH;
        let b_nf_out = b_nf_in + 1;

        // Input section range check & VALUE/SUM hold
        fill_range_block(&mut trace, b_owner * STRIDE, input.value, sum)?;
        let val_limbs = limbs(input.value)?;
        let sum_limbs = limbs(sum)?;
        for row in (b_owner + 1) * STRIDE..self.rows {
            let r = &mut trace[row * COLS..(row + 1) * COLS];
            r[SUM..SUM + 2].copy_from_slice(&sum_limbs);
            if row < (b_cm + 1) * STRIDE {
                r[VALUE..VALUE + 2].copy_from_slice(&val_limbs);
            }
        }

        // OWNER block
        let mut owner_in = [F::ZERO; WIDTH];
        owner_in[..D].copy_from_slice(&hash::tag_block(TAG_OWNER));
        owner_in[D..].copy_from_slice(&input.sk);
        let owner_d = fill_poseidon2_block(&mut trace, b_owner * STRIDE, owner_in);

        // HIDDEN block
        let mut hidden_in = [F::ZERO; WIDTH];
        hidden_in[..D].copy_from_slice(&owner_d);
        hidden_in[D..].copy_from_slice(&input.blinding);
        let hidden_d = fill_poseidon2_block(&mut trace, b_hidden * STRIDE, hidden_in);

        // INPUT_CM block
        let mut cm_in = [F::ZERO; WIDTH];
        cm_in[..D].copy_from_slice(&hash::note_header(input.value, ASSET)?);
        cm_in[D..].copy_from_slice(&hidden_d);
        let cm_d = fill_poseidon2_block(&mut trace, b_cm * STRIDE, cm_in);

        // Hold SK across b_owner..=b_nf_out and CM across b_cm..=b_nf_in
        for row in b_owner * STRIDE..b_nf_out * STRIDE + 15 {
            trace[row * COLS + SK..row * COLS + SK + D].copy_from_slice(&input.sk);
        }
        for row in b_cm * STRIDE + 14..b_nf_in * STRIDE + 15 {
            trace[row * COLS + CM..row * COLS + CM + D].copy_from_slice(&cm_d);
        }

        // Merkle path blocks
        let mut cur = cm_d;
        for (i, step) in input.path.iter().enumerate() {
            let prev_chain_row = (b_cm + i) * STRIDE + 15;
            trace[prev_chain_row * COLS + SIDE] = F::from_bool(step.right);
            let mut m_in = [F::ZERO; WIDTH];
            if step.right {
                m_in[..D].copy_from_slice(&step.sibling);
                m_in[D..].copy_from_slice(&cur);
            } else {
                m_in[..D].copy_from_slice(&cur);
                m_in[D..].copy_from_slice(&step.sibling);
            }
            cur = fill_poseidon2_block(&mut trace, (b_merkle0 + i) * STRIDE, m_in);
        }

        // NF_IN block
        let mut nf_in_blk = [F::ZERO; WIDTH];
        nf_in_blk[..D].copy_from_slice(&hash::tag_block(TAG_NULLIFIER));
        nf_in_blk[D..].copy_from_slice(&cm_d);
        let nf_mid = fill_poseidon2_block(&mut trace, b_nf_in * STRIDE, nf_in_blk);

        // NF_OUT block
        let mut nf_out_blk = [F::ZERO; WIDTH];
        nf_out_blk[..D].copy_from_slice(&nf_mid);
        nf_out_blk[D..].copy_from_slice(&input.sk);
        let _ = fill_poseidon2_block(&mut trace, b_nf_out * STRIDE, nf_out_blk);

        // Padding blocks must satisfy period-16 Poseidon2 constraints.
        let total_blocks = self.rows / STRIDE;
        for b in (b_nf_out + 1)..total_blocks {
            let _ = fill_poseidon2_block(&mut trace, b * STRIDE, [F::ZERO; WIDTH]);
        }

        Ok(RowMajorMatrix::new(trace, COLS))
    }
}

impl BaseAir<F> for SpendAir {
    fn width(&self) -> usize {
        COLS
    }
    fn num_public_values(&self) -> usize {
        PV_OUTPUTS + D * self.n
    }
    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        let mut cols = Vec::with_capacity(45);
        cols.extend(STATE..STATE + WIDTH);
        cols.extend(FEED..FEED + D);
        cols.extend(SK..SK + D);
        cols.extend(CM..CM + D);
        cols.extend(VALUE..VALUE + 2);
        cols.extend(SUM..SUM + 2);
        cols.push(ACC);
        cols
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for SpendAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let local: Vec<AB::Expr> = main.current_slice().iter().map(|&v| v.into()).collect();
        let next: Vec<AB::Expr> = main.next_slice().iter().map(|&v| v.into()).collect();
        let pv: Vec<AB::Expr> = b.public_values().iter().map(|&v| v.into()).collect();
        let per: Vec<AB::Expr> = b.periodic_values().iter().map(|&v| v.into()).collect();

        // 1. Poseidon2-16 period-16 schedule + Davies-Meyer feed-forward
        for i in 0..D {
            b.when(per[PER_IS_HASH_START].clone())
                .assert_eq(local[FEED + i].clone(), local[STATE + i].clone());
            b.when_transition()
                .when(per[PER_HOLD_FEED].clone())
                .assert_eq(next[FEED + i].clone(), local[FEED + i].clone());
            b.when_transition()
                .when(per[PER_IS_FEED].clone())
                .assert_eq(
                    next[STATE + i].clone(),
                    local[STATE + i].clone() + local[FEED + i].clone(),
                );
            b.when_transition()
                .when(per[PER_IS_COPY_OUT].clone())
                .assert_eq(next[STATE + i].clone(), local[STATE + i].clone());
        }

        // Initial external MDS + full round 0
        {
            let mut st: [AB::Expr; WIDTH] = core::array::from_fn(|i| local[STATE + i].clone());
            GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
            for i in 0..WIDTH {
                st[i] = cube(st[i].clone() + per[PER_RC + i].clone());
            }
            GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
            for i in 0..WIDTH {
                b.when_transition()
                    .when(per[PER_IS_INIT0].clone())
                    .assert_eq(next[STATE + i].clone(), st[i].clone());
            }
        }

        // Remaining full rounds (initial 1..4 and terminal 0..4)
        {
            let mut st: [AB::Expr; WIDTH] =
                core::array::from_fn(|i| cube(local[STATE + i].clone() + per[PER_RC + i].clone()));
            GenericPoseidon2LinearLayersKoalaBear::external_linear_layer(&mut st);
            for i in 0..WIDTH {
                b.when_transition()
                    .when(per[PER_IS_FULL].clone())
                    .assert_eq(next[STATE + i].clone(), st[i].clone());
            }
        }

        // 4 packed partial rounds per row
        {
            let mut st: [AB::Expr; WIDTH] = core::array::from_fn(|i| local[STATE + i].clone());
            let mut tr = b.when_transition();
            let mut gate = tr.when(per[PER_IS_PARTIAL4].clone());
            for step in 0..4 {
                let y = cube(st[0].clone() + per[PER_RC + step].clone());
                if step < 3 {
                    gate.assert_eq(local[P_MID + step].clone(), y);
                    st[0] = local[P_MID + step].clone();
                } else {
                    st[0] = y;
                }
                GenericPoseidon2LinearLayersKoalaBear::internal_linear_layer(&mut st);
            }
            for i in 0..WIDTH {
                gate.assert_eq(next[STATE + i].clone(), st[i].clone());
            }
        }

        // 2. Register holds
        for i in 0..2 {
            b.when_transition()
                .when(per[PER_HOLD_VAL].clone())
                .assert_eq(next[VALUE + i].clone(), local[VALUE + i].clone());
        }
        for i in 0..D {
            b.when_transition()
                .when(per[PER_HOLD_SK].clone())
                .assert_eq(next[SK + i].clone(), local[SK + i].clone());
            b.when_transition()
                .when(per[PER_HOLD_CM].clone())
                .assert_eq(next[CM + i].clone(), local[CM + i].clone());
        }

        // 3. Protocol wiring (headers, owner, chaining, Merkle, nullifier, public outputs)
        {
            let mut gate = b.when(per[PER_HEADER].clone());
            gate.assert_eq(local[STATE].clone(), AB::Expr::from_u32(TAG_NOTE));
            gate.assert_eq(local[STATE + 1].clone(), local[VALUE].clone());
            gate.assert_eq(local[STATE + 2].clone(), local[VALUE + 1].clone());
            gate.assert_eq(local[STATE + 3].clone(), pv[PV_ASSET].clone());
            for i in 4..D {
                gate.assert_zero(local[STATE + i].clone());
            }
        }
        {
            let mut gate = b.when(per[PER_OWNER].clone());
            gate.assert_eq(local[SUM].clone(), local[VALUE].clone());
            gate.assert_eq(local[SUM + 1].clone(), local[VALUE + 1].clone());
            gate.assert_eq(local[STATE].clone(), AB::Expr::from_u32(TAG_OWNER));
            for i in 1..D {
                gate.assert_zero(local[STATE + i].clone());
            }
            for i in 0..D {
                gate.assert_eq(local[STATE + D + i].clone(), local[SK + i].clone());
            }
        }
        for i in 0..D {
            b.when(per[PER_LATCH_CM].clone())
                .assert_eq(local[STATE + i].clone(), local[CM + i].clone());
            b.when_transition()
                .when(per[PER_CHAIN_LEFT].clone())
                .assert_eq(next[STATE + i].clone(), local[STATE + i].clone());
            b.when_transition()
                .when(per[PER_CHAIN_RIGHT].clone())
                .assert_eq(next[STATE + D + i].clone(), local[STATE + i].clone());
            b.when(per[PER_ANCHOR].clone())
                .assert_eq(local[STATE + i].clone(), pv[PV_ROOT + i].clone());
            b.when(per[PER_NF_KEY].clone())
                .assert_eq(local[STATE + D + i].clone(), local[SK + i].clone());
            b.when(per[PER_NF_END].clone())
                .assert_eq(local[STATE + i].clone(), pv[PV_NF + i].clone());
        }
        {
            let mut gate = b.when(per[PER_NF_IN].clone());
            gate.assert_eq(local[STATE].clone(), AB::Expr::from_u32(TAG_NULLIFIER));
            for i in 1..D {
                gate.assert_zero(local[STATE + i].clone());
            }
            for i in 0..D {
                gate.assert_eq(local[STATE + D + i].clone(), local[CM + i].clone());
            }
        }
        {
            let side = local[SIDE].clone();
            b.assert_bool(side.clone());
            let mut tr = b.when_transition();
            let mut gate = tr.when(per[PER_MERKLE].clone());
            for i in 0..D {
                gate.assert_zero(
                    (AB::Expr::ONE - side.clone())
                        * (next[STATE + i].clone() - local[STATE + i].clone()),
                );
                gate.assert_zero(
                    side.clone() * (next[STATE + D + i].clone() - local[STATE + i].clone()),
                );
            }
        }
        for j in 0..self.n {
            for i in 0..D {
                b.when(per[PER_OUTPUT + j].clone())
                    .assert_eq(local[STATE + i].clone(), pv[PV_OUTPUTS + D * j + i].clone());
            }
        }

        // 4. 26-bit limb range checks (4 rows x 7 bits, top 2 bits zeroed on row 3)
        let mut chunk = AB::Expr::ZERO;
        for bit_idx in 0..7 {
            let bit = local[BITS + bit_idx].clone();
            b.assert_bool(bit.clone());
            chunk += bit * AB::Expr::from_u32(1 << bit_idx);
        }
        b.when(per[PER_R_TOP].clone())
            .assert_zero(local[BITS + 5].clone());
        b.when(per[PER_R_TOP].clone())
            .assert_zero(local[BITS + 6].clone());
        b.when(per[PER_R_START].clone())
            .assert_zero(local[ACC].clone());
        b.when_transition().assert_zero(
            per[PER_R_STEP].clone() * (next[ACC].clone() - local[ACC].clone())
                - per[PER_R_SHIFT].clone() * chunk.clone(),
        );
        let top_sum = local[ACC].clone() + chunk * AB::Expr::from_u32(1 << 21);
        for (k, &col) in CHECKED_COLS.iter().enumerate() {
            b.when(per[PER_R_END + k].clone())
                .assert_eq(top_sum.clone(), local[col].clone());
        }

        // 5. Running-sum conservation (initial SUM = fee + payout_sats; checked at every step)
        let carry = local[CARRY].clone();
        let add = per[PER_ADD].clone();
        b.assert_bool(carry.clone());
        b.assert_zero((AB::Expr::ONE - add.clone()) * carry.clone());
        for i in 0..2 {
            b.when_first_row()
                .assert_eq(local[SUM + i].clone(), pv[PV_EXIT_TOTAL + i].clone());
            let carry_term = if i == 0 {
                -carry.clone() * AB::Expr::from_u64(RADIX)
            } else {
                carry.clone()
            };
            b.when_transition().assert_eq(
                next[SUM + i].clone(),
                local[SUM + i].clone() + add.clone() * local[VALUE + i].clone() + carry_term,
            );
        }
    }
}

fn public(root: Digest, s: &Spend, memo_hash: Hash) -> Result<Vec<F>> {
    let payout_sats = s.payout.map_or(0, |p| p.sats);
    let payout_recipient = s.payout.map_or([0u8; 32], |p| p.recipient);
    let exit_total = s
        .fee
        .checked_add(payout_sats)
        .context("exit total overflow")?;
    let mut pv = Vec::with_capacity(PV_OUTPUTS + D * s.notes.len());
    pv.extend(root);
    pv.extend(hash::digest_from_bytes(&s.nullifier)?);
    pv.push(F::from_u32(ASSET));
    pv.extend(limbs(exit_total)?);
    pv.extend(limbs(s.fee)?);
    pv.extend(limbs(payout_sats)?);
    pv.extend(bytes_to_limbs16(&payout_recipient));
    pv.extend(bytes_to_limbs16(&memo_hash));
    for n in &s.notes {
        pv.extend(hash::digest_from_bytes(&n.commitment)?);
    }
    Ok(pv)
}

pub fn security_report(num_outputs: usize) -> Result<SecurityBits> {
    let air = SpendAir::new(num_outputs)?;
    Ok(security(&air, PARAMS, air.rows.ilog2() as usize))
}

pub(crate) fn prove(
    root: Digest,
    s: &Spend,
    memo_hash: Hash,
    input: &InputNote,
    outputs: &[OutputNote],
    entropy: &[u8; PROVER_ENTROPY_BYTES],
) -> Result<Vec<u8>> {
    let air = SpendAir::new(outputs.len())?;
    let bounds = security(&air, PARAMS, air.rows.ilog2() as usize);
    ensure!(
        bounds.conjectured >= 128,
        "FRI conjectured bound {} bits",
        bounds.conjectured
    );
    let exit_total = s
        .fee
        .checked_add(s.payout.map_or(0, |p| p.sats))
        .context("exit total overflow")?;
    let trace = air.trace(input, outputs, exit_total)?;
    let p = p3_uni_stark::prove(
        &config(PARAMS, entropy),
        &air,
        trace,
        &public(root, s, memo_hash)?,
    )
    .map_err(|e| anyhow::anyhow!("spend prover: {e:?}"))?;
    encode_proof(&p)
}

pub(crate) fn verify(root: Digest, s: &Spend, memo_hash: Hash, bytes: &[u8]) -> Result<()> {
    let air = SpendAir::new(s.notes.len())?;
    let p = decode_proof(bytes, MAX_PROOF_BYTES, air.rows)?;
    p3_uni_stark::verify(
        &config(PARAMS, &[0; PROVER_ENTROPY_BYTES]),
        &air,
        &p,
        &public(root, s, memo_hash)?,
    )
    .map_err(|_| anyhow::anyhow!("invalid spend proof"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Payout, Sealed, tree::Notes};
    fn test_digest(seed: u32) -> Digest {
        let mut d = [F::ZERO; D];
        d[0] = F::from_u32(seed);
        d
    }

    fn dummy_memo() -> crate::Memo {
        crate::Memo::OffChain
    }

    #[test]
    fn unified_air_proves_verifies_and_rejects_tampering_and_overspend() -> Result<()> {
        let sk = test_digest(11);
        let owner = hash::owner(&sk);
        let blinding = test_digest(22);
        let input_cm = hash::commitment(10_000, ASSET, &owner, &blinding)?;
        let mut notes = Notes::new(crate::Profile::Poseidon2);
        notes.append(hash::digest_to_bytes(&input_cm))?;
        let root = hash::digest_from_bytes(&notes.root())?;
        let path = notes
            .path(0)?
            .into_iter()
            .map(|st| {
                Ok(hash::PathStep {
                    sibling: hash::digest_from_bytes(&st.sibling)?,
                    right: st.right,
                })
            })
            .collect::<Result<_>>()?;
        let input = InputNote {
            value: 10_000,
            sk,
            blinding,
            path,
        };
        let outputs = vec![
            OutputNote {
                value: 7_000,
                owner: test_digest(33),
                blinding: test_digest(44),
            },
            OutputNote {
                value: 3_000,
                owner,
                blinding: test_digest(55),
            },
        ];
        let sealed = outputs
            .iter()
            .map(|o| {
                Ok(Sealed {
                    commitment: hash::digest_to_bytes(&hash::commitment(
                        o.value,
                        ASSET,
                        &o.owner,
                        &o.blinding,
                    )?),
                    memo: dummy_memo(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let spend = Spend {
            anchor: 1,
            nullifier: hash::digest_to_bytes(&hash::nullifier(&input_cm, &sk)),
            fee: 0,
            payout: None,
            notes: sealed,
        };
        let memo_hash = [7u8; 32];
        let entropy = [9u8; PROVER_ENTROPY_BYTES];
        let proof = prove(root, &spend, memo_hash, &input, &outputs, &entropy)?;
        let sec = security_report(outputs.len())?;
        ensure!(sec.conjectured >= 128, "conjectured security dropped");
        eprintln!(
            "compact 2-output STARK: {} bytes (proven={} bits, conjectured={} bits)",
            proof.len(),
            sec.proven,
            sec.conjectured
        );
        verify(root, &spend, memo_hash, &proof)?;

        // Statement tampering must fail independently of wallet checks.
        let mut bad_memo = memo_hash;
        bad_memo[0] ^= 1;
        ensure!(verify(root, &spend, bad_memo, &proof).is_err());

        let mut bad_fee = spend.clone();
        bad_fee.fee = 1;
        ensure!(verify(root, &bad_fee, memo_hash, &proof).is_err());

        let mut bad_output = spend.clone();
        let mut cm0 = hash::digest_from_bytes(&bad_output.notes[0].commitment)?;
        cm0[0] += F::ONE;
        bad_output.notes[0].commitment = hash::digest_to_bytes(&cm0);
        ensure!(verify(root, &bad_output, memo_hash, &proof).is_err());

        // Overspend must fail both trace construction and direct AIR verification.
        let air = SpendAir::new(outputs.len())?;
        let mut overspent = outputs.clone();
        overspent[0].value += 1;
        ensure!(air.trace(&input, &overspent, 0).is_err());

        let mut forged = air.trace(&input, &outputs, 0)?;
        for row in 0..STRIDE {
            forged.values[row * COLS + VALUE] += F::ONE;
        }
        let forged_ok = p3_uni_stark::prove(
            &config(PARAMS, &entropy),
            &air,
            forged,
            &public(root, &spend, memo_hash)?,
        )
        .ok()
        .and_then(|p| {
            p3_uni_stark::verify(
                &config(PARAMS, &[0; PROVER_ENTROPY_BYTES]),
                &air,
                &p,
                &public(root, &spend, memo_hash).ok()?,
            )
            .ok()
        });
        ensure!(forged_ok.is_none(), "AIR accepted a forged output value");

        // Zero-change full withdrawal also works in the exact same AIR.
        let exit = Spend {
            anchor: 1,
            nullifier: hash::digest_to_bytes(&hash::nullifier(&input_cm, &sk)),
            fee: 1_000,
            payout: Some(Payout {
                sats: 9_000,
                recipient: [42u8; 32],
            }),
            notes: vec![],
        };
        let exit_proof = prove(root, &exit, memo_hash, &input, &[], &entropy)?;
        eprintln!("compact 0-change exit STARK: {} bytes", exit_proof.len());
        verify(root, &exit, memo_hash, &exit_proof)?;
        let mut redirected = exit.clone();
        redirected.payout.as_mut().unwrap().recipient[0] ^= 1;
        ensure!(verify(root, &redirected, memo_hash, &exit_proof).is_err());
        Ok(())
    }
}
