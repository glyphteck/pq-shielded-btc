//! Compact SHA-256 hiding-FRI STARK configuration and fixed-width binary codec.
//! Uses Bitcoin's own SHA-256 for Merkle commitments (32-byte raw digests) and
//! Fiat-Shamir transcripts, and serializes proofs without varint overhead.
use crate::hash::F;
use anyhow::{Context, Result, ensure};
use p3_air::{
    Air,
    symbolic::{AirLayout, SymbolicAirBuilder},
};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{
    BasedVectorSpace, PrimeCharacteristicRing, PrimeField32, coset::TwoAdicMultiplicativeCoset,
    extension::QuinticTrinomialExtensionField,
};
use p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriParameters, FriProof, HidingFriPcs};
use p3_merkle_tree::{MerkleCap, MerkleTreeHidingMmcs, PrunedMerklePaths};
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, SerializingHasher};
use p3_uni_stark::{
    Commitments, ConjecturedSecurity, GrindingSites, OpenedValues, OpeningShape, Proof,
    ProvenSecurity, StarkConfig, StarkSecurityParams,
};
use rand::{SeedableRng, rngs::StdRng};
use sha2::{Digest as _, Sha256 as Sha256Core};

pub const EXT_DEGREE: usize = 5;
pub const DIGEST_BYTES: usize = 32;
pub const SALT_ELEMS: usize = 5;
pub const CAP_HEIGHT: usize = 0;
pub const NUM_RANDOM_CODEWORDS: usize = EXT_DEGREE;
pub const MODULUS_BITS: usize = 31 * EXT_DEGREE;
pub const COLLISION_BITS: usize = 128;
pub const PROVER_ENTROPY_BYTES: usize = 64;

pub type Challenge = QuinticTrinomialExtensionField<F>;

#[derive(Clone, Copy, Debug, Default)]
pub struct Sha256;

impl CryptographicHasher<u8, [u8; DIGEST_BYTES]> for Sha256 {
    fn hash_iter<I>(&self, input: I) -> [u8; DIGEST_BYTES]
    where
        I: IntoIterator<Item = u8>,
    {
        let mut hasher = Sha256Core::new();
        let mut buf = [0u8; 512];
        let mut len = 0;
        for byte in input {
            buf[len] = byte;
            len += 1;
            if len == buf.len() {
                hasher.update(&buf);
                len = 0;
            }
        }
        if len > 0 {
            hasher.update(&buf[..len]);
        }
        hasher.finalize().into()
    }

    fn hash_iter_slices<'a, I>(&self, input: I) -> [u8; DIGEST_BYTES]
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let mut hasher = Sha256Core::new();
        for chunk in input {
            hasher.update(chunk);
        }
        hasher.finalize().into()
    }
}

type LeafHash = SerializingHasher<Sha256>;
type Compress = CompressionFunctionFromHasher<Sha256, 2, DIGEST_BYTES>;
type Dft = Radix2DitParallel<F>;
type Challenger = SerializingChallenger32<F, HashChallenger<u8, Sha256, DIGEST_BYTES>>;
type HidingMmcs =
    MerkleTreeHidingMmcs<F, u8, LeafHash, Compress, StdRng, 2, DIGEST_BYTES, SALT_ELEMS>;
type ChallengeHidingMmcs = ExtensionMmcs<F, Challenge, HidingMmcs>;

pub type Config = StarkConfig<
    HidingFriPcs<F, Dft, HidingMmcs, ChallengeHidingMmcs, StdRng>,
    Challenge,
    Challenger,
>;
pub type StarkProof = Proof<Config>;

#[derive(Clone, Copy, Debug)]
pub struct FriSettings {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub max_log_arity: usize,
    pub log_final_poly_len: usize,
    pub batch_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub query_pow_bits: usize,
    pub ood_pow_bits: usize,
}

/// 128-bit conjectured FRI soundness (bounded by 128-bit SHA-256 collision resistance)
/// with 20 bits of query grinding, arity-8 folding, and 16 FRI queries at rate 1/128.
pub const PARAMS: FriSettings = FriSettings {
    log_blowup: 7,
    num_queries: 16,
    max_log_arity: 3,
    log_final_poly_len: 5,
    batch_pow_bits: 16,
    commit_pow_bits: 8,
    query_pow_bits: 20,
    ood_pow_bits: 16,
};

impl FriSettings {
    pub fn fri<M>(self, mmcs: M) -> FriParameters<M> {
        FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: self.log_final_poly_len,
            max_log_arity: self.max_log_arity,
            num_queries: self.num_queries,
            batch_proof_of_work_bits: self.batch_pow_bits,
            commit_proof_of_work_bits: self.commit_pow_bits,
            query_proof_of_work_bits: self.query_pow_bits,
            mmcs,
        }
    }
}

pub fn config(s: FriSettings, entropy: &[u8; PROVER_ENTROPY_BYTES]) -> Config {
    let seed = |half: usize| -> [u8; 32] { entropy[32 * half..32 * half + 32].try_into().unwrap() };
    let mmcs = HidingMmcs::new(
        LeafHash::new(Sha256),
        Compress::new(Sha256),
        CAP_HEIGHT,
        StdRng::from_seed(seed(0)),
    );
    let fri = s.fri(ChallengeHidingMmcs::new(mmcs.clone()));
    let pcs = HidingFriPcs::new(
        Dft::default(),
        mmcs,
        fri,
        NUM_RANDOM_CODEWORDS,
        StdRng::from_seed(seed(1)),
    );
    let challenger = Challenger::from_hasher(Vec::new(), Sha256);
    StarkConfig::new(pcs, challenger).with_ood_proof_of_work_bits(s.ood_pow_bits)
}

#[derive(Clone, Copy, Debug)]
pub struct SecurityBits {
    pub proven: usize,
    pub conjectured: usize,
}

pub fn security<A>(air: &A, s: FriSettings, log_trace_rows: usize) -> SecurityBits
where
    A: Air<SymbolicAirBuilder<F, Challenge>>,
{
    let fri = s.fri(());
    let params = StarkSecurityParams::from_air::<F, Challenge, _>(
        fri.security_regime(),
        air,
        AirLayout::from_air::<F>(air),
        TwoAdicMultiplicativeCoset::new(F::ONE, log_trace_rows).unwrap(),
        MODULUS_BITS,
        COLLISION_BITS,
        2,
        OpeningShape::hiding(NUM_RANDOM_CODEWORDS),
        GrindingSites {
            out_of_domain: s.ood_pow_bits,
            ..fri.grinding_sites()
        },
    );
    let proven = ProvenSecurity::compute_from_proof(log_trace_rows + 1, &params);
    let conjectured = ConjecturedSecurity::compute_from_params(&params, log_trace_rows + 1);
    SecurityBits {
        proven: proven.unique_decoding_bits.max(proven.list_decoding_bits),
        conjectured: conjectured.security_bits,
    }
}

pub fn rows_for_zk(num_queries: usize) -> usize {
    (2 * (num_queries + EXT_DEGREE * 2)).next_power_of_two()
}

// --- Canonical fixed-width binary codec (no varint overhead) ---

fn put_u16(out: &mut Vec<u8>, n: usize) -> Result<()> {
    out.extend_from_slice(&u16::try_from(n).context("count overflow")?.to_le_bytes());
    Ok(())
}

fn put_f(out: &mut Vec<u8>, v: F) {
    out.extend_from_slice(&v.as_canonical_u32().to_le_bytes());
}

fn put_ef(out: &mut Vec<u8>, v: Challenge) {
    for &c in v.as_basis_coefficients_slice() {
        put_f(out, c);
    }
}

fn put_cap(out: &mut Vec<u8>, cap: &MerkleCap<F, [u8; DIGEST_BYTES]>) -> Result<()> {
    let roots = cap.roots();
    ensure!(roots.len() == 1 << CAP_HEIGHT, "unexpected cap height");
    for d in roots {
        out.extend_from_slice(d);
    }
    Ok(())
}

fn put_salts(out: &mut Vec<u8>, salts: &[Vec<Vec<F>>]) -> Result<()> {
    put_u16(out, salts.len())?;
    for q in salts {
        put_u16(out, q.len())?;
        for m in q {
            ensure!(m.len() == SALT_ELEMS, "unexpected salt width");
            for &s in m {
                put_f(out, s);
            }
        }
    }
    Ok(())
}

fn put_pruned(out: &mut Vec<u8>, p: &PrunedMerklePaths<u8, DIGEST_BYTES>) -> Result<()> {
    put_u16(out, p.sibling_hashes.len())?;
    for d in &p.sibling_hashes {
        out.extend_from_slice(d);
    }
    Ok(())
}

pub fn encode_proof(proof: &StarkProof) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(48 * 1024);
    out.push(u8::try_from(proof.degree_bits).context("degree_bits")?);
    put_f(&mut out, proof.ood_pow_witness);

    put_cap(&mut out, &proof.commitments.trace)?;
    put_cap(&mut out, &proof.commitments.quotient_chunks)?;
    let random_com = proof
        .commitments
        .random
        .as_ref()
        .context("missing random commitment")?;
    put_cap(&mut out, random_com)?;

    let ov = &proof.opened_values;
    ensure!(ov.preprocessed.is_none(), "unexpected preprocessed opening");
    put_u16(&mut out, ov.trace_local.len())?;
    for &c in &ov.trace_local {
        put_ef(&mut out, c);
    }
    let trace_next = ov.trace_next.as_ref().context("missing trace_next")?;
    put_u16(&mut out, trace_next.len())?;
    for &c in trace_next {
        put_ef(&mut out, c);
    }
    put_u16(&mut out, ov.quotient_chunks.len())?;
    for chunk in &ov.quotient_chunks {
        put_u16(&mut out, chunk.len())?;
        for &c in chunk {
            put_ef(&mut out, c);
        }
    }
    let random_ov = ov.random.as_ref().context("missing random opening")?;
    put_u16(&mut out, random_ov.len())?;
    for &c in random_ov {
        put_ef(&mut out, c);
    }

    let (pcs_opened, fri) = &proof.opening_proof;
    put_u16(&mut out, pcs_opened.len())?;
    for round in pcs_opened {
        put_u16(&mut out, round.len())?;
        for mat in round {
            put_u16(&mut out, mat.len())?;
            for point in mat {
                put_u16(&mut out, point.len())?;
                for &c in point {
                    put_ef(&mut out, c);
                }
            }
        }
    }

    put_f(&mut out, fri.batch_pow_witness);
    put_f(&mut out, fri.query_pow_witness);
    put_u16(&mut out, fri.commit_phase_commits.len())?;
    for cap in &fri.commit_phase_commits {
        put_cap(&mut out, cap)?;
    }
    put_u16(&mut out, fri.commit_pow_witnesses.len())?;
    for &w in &fri.commit_pow_witnesses {
        put_f(&mut out, w);
    }
    put_u16(&mut out, fri.input_openings.len())?;
    for batch in &fri.input_openings {
        put_u16(&mut out, batch.opened_values.len())?;
        for q in &batch.opened_values {
            put_u16(&mut out, q.len())?;
            for m in q {
                put_u16(&mut out, m.len())?;
                for &v in m {
                    put_f(&mut out, v);
                }
            }
        }
        put_salts(&mut out, &batch.opening_proof.0)?;
        put_pruned(&mut out, &batch.opening_proof.1)?;
    }
    put_u16(&mut out, fri.commit_phase_openings.len())?;
    for step in &fri.commit_phase_openings {
        put_u16(&mut out, step.sibling_values.len())?;
        for q in &step.sibling_values {
            put_u16(&mut out, q.len())?;
            for &c in q {
                put_ef(&mut out, c);
            }
        }
        put_salts(&mut out, &step.opening_proof.0)?;
        put_pruned(&mut out, &step.opening_proof.1)?;
    }
    put_u16(&mut out, fri.final_poly.len())?;
    for &c in &fri.final_poly {
        put_ef(&mut out, c);
    }
    Ok(out)
}

fn take<'a, const N: usize>(input: &mut &'a [u8]) -> Result<&'a [u8; N]> {
    let (head, tail) = input.split_first_chunk::<N>().context("truncated proof")?;
    *input = tail;
    Ok(head)
}

fn get_u16(input: &mut &[u8], limit: usize) -> Result<usize> {
    let n = usize::from(u16::from_le_bytes(*take::<2>(input)?));
    ensure!(n <= limit, "proof field exceeds limit");
    Ok(n)
}

fn get_f(input: &mut &[u8]) -> Result<F> {
    let raw = u32::from_le_bytes(*take::<4>(input)?);
    ensure!(raw < F::ORDER_U32, "noncanonical proof field element");
    Ok(F::from_u32(raw))
}

fn get_ef(input: &mut &[u8]) -> Result<Challenge> {
    let mut coeffs = [F::ZERO; EXT_DEGREE];
    for c in &mut coeffs {
        *c = get_f(input)?;
    }
    Challenge::from_basis_coefficients_slice(&coeffs).context("extension element")
}

fn get_cap(input: &mut &[u8]) -> Result<MerkleCap<F, [u8; DIGEST_BYTES]>> {
    let mut roots = Vec::with_capacity(1 << CAP_HEIGHT);
    for _ in 0..(1 << CAP_HEIGHT) {
        roots.push(*take::<DIGEST_BYTES>(input)?);
    }
    Ok(MerkleCap::new(roots))
}

fn get_salts(input: &mut &[u8]) -> Result<Vec<Vec<Vec<F>>>> {
    let nq = get_u16(input, 256)?;
    let mut out = Vec::with_capacity(nq);
    for _ in 0..nq {
        let nm = get_u16(input, 16)?;
        let mut q = Vec::with_capacity(nm);
        for _ in 0..nm {
            let mut m = Vec::with_capacity(SALT_ELEMS);
            for _ in 0..SALT_ELEMS {
                m.push(get_f(input)?);
            }
            q.push(m);
        }
        out.push(q);
    }
    Ok(out)
}

fn get_pruned(input: &mut &[u8]) -> Result<PrunedMerklePaths<u8, DIGEST_BYTES>> {
    let n = get_u16(input, 4096)?;
    let mut sibling_hashes = Vec::with_capacity(n);
    for _ in 0..n {
        sibling_hashes.push(*take::<DIGEST_BYTES>(input)?);
    }
    Ok(PrunedMerklePaths { sibling_hashes })
}

pub fn decode_proof(
    mut bytes: &[u8],
    max_bytes: usize,
    expected_rows: usize,
) -> Result<StarkProof> {
    ensure!(bytes.len() <= max_bytes, "oversized proof");
    let degree_bits = usize::from(take::<1>(&mut bytes)?[0]);
    ensure!(
        degree_bits == expected_rows.trailing_zeros() as usize + 1,
        "wrong proof height"
    );
    let ood_pow_witness = get_f(&mut bytes)?;

    let commitments = Commitments {
        trace: get_cap(&mut bytes)?,
        quotient_chunks: get_cap(&mut bytes)?,
        random: Some(get_cap(&mut bytes)?),
    };

    let n_local = get_u16(&mut bytes, 1024)?;
    let trace_local = (0..n_local)
        .map(|_| get_ef(&mut bytes))
        .collect::<Result<_>>()?;
    let n_next = get_u16(&mut bytes, 1024)?;
    let trace_next = Some(
        (0..n_next)
            .map(|_| get_ef(&mut bytes))
            .collect::<Result<_>>()?,
    );
    let n_chunks = get_u16(&mut bytes, 16)?;
    let mut quotient_chunks = Vec::with_capacity(n_chunks);
    for _ in 0..n_chunks {
        let len = get_u16(&mut bytes, 64)?;
        quotient_chunks.push(
            (0..len)
                .map(|_| get_ef(&mut bytes))
                .collect::<Result<_>>()?,
        );
    }
    let n_rand = get_u16(&mut bytes, 64)?;
    let random = Some(
        (0..n_rand)
            .map(|_| get_ef(&mut bytes))
            .collect::<Result<_>>()?,
    );
    let opened_values = OpenedValues {
        trace_local,
        trace_next,
        preprocessed: None,
        quotient_chunks,
        random,
    };

    let n_rounds = get_u16(&mut bytes, 16)?;
    let mut pcs_opened = Vec::with_capacity(n_rounds);
    for _ in 0..n_rounds {
        let n_mats = get_u16(&mut bytes, 16)?;
        let mut round = Vec::with_capacity(n_mats);
        for _ in 0..n_mats {
            let n_pts = get_u16(&mut bytes, 8)?;
            let mut mat = Vec::with_capacity(n_pts);
            for _ in 0..n_pts {
                let n_vals = get_u16(&mut bytes, 1024)?;
                mat.push(
                    (0..n_vals)
                        .map(|_| get_ef(&mut bytes))
                        .collect::<Result<_>>()?,
                );
            }
            round.push(mat);
        }
        pcs_opened.push(round);
    }

    let batch_pow_witness = get_f(&mut bytes)?;
    let query_pow_witness = get_f(&mut bytes)?;
    let n_commits = get_u16(&mut bytes, 32)?;
    let commit_phase_commits = (0..n_commits)
        .map(|_| get_cap(&mut bytes))
        .collect::<Result<_>>()?;
    let n_cpow = get_u16(&mut bytes, 32)?;
    let commit_pow_witnesses = (0..n_cpow)
        .map(|_| get_f(&mut bytes))
        .collect::<Result<_>>()?;

    let n_batches = get_u16(&mut bytes, 16)?;
    let mut input_openings = Vec::with_capacity(n_batches);
    for _ in 0..n_batches {
        let nq = get_u16(&mut bytes, 256)?;
        let mut vals = Vec::with_capacity(nq);
        for _ in 0..nq {
            let nm = get_u16(&mut bytes, 16)?;
            let mut q = Vec::with_capacity(nm);
            for _ in 0..nm {
                let nv = get_u16(&mut bytes, 1024)?;
                q.push((0..nv).map(|_| get_f(&mut bytes)).collect::<Result<_>>()?);
            }
            vals.push(q);
        }
        let salts = get_salts(&mut bytes)?;
        let pruned = get_pruned(&mut bytes)?;
        input_openings.push(BatchMultiOpening {
            opened_values: vals,
            opening_proof: (salts, pruned),
        });
    }

    let n_steps = get_u16(&mut bytes, 32)?;
    let mut commit_phase_openings = Vec::with_capacity(n_steps);
    for _ in 0..n_steps {
        let nq = get_u16(&mut bytes, 256)?;
        let mut sibling_values = Vec::with_capacity(nq);
        for _ in 0..nq {
            let ns = get_u16(&mut bytes, 16)?;
            sibling_values.push((0..ns).map(|_| get_ef(&mut bytes)).collect::<Result<_>>()?);
        }
        let salts = get_salts(&mut bytes)?;
        let pruned = get_pruned(&mut bytes)?;
        commit_phase_openings.push(CommitPhaseMultiStep {
            sibling_values,
            opening_proof: (salts, pruned),
        });
    }

    let n_final = get_u16(&mut bytes, 64)?;
    let final_poly = (0..n_final)
        .map(|_| get_ef(&mut bytes))
        .collect::<Result<_>>()?;

    ensure!(bytes.is_empty(), "trailing proof bytes");

    Ok(Proof {
        commitments,
        opened_values,
        opening_proof: (
            pcs_opened,
            FriProof {
                batch_pow_witness,
                commit_phase_commits,
                commit_pow_witnesses,
                input_openings,
                commit_phase_openings,
                final_poly,
                query_pow_witness,
            },
        ),
        degree_bits,
        ood_pow_witness,
    })
}
