//! binary aggregation of local spend proofs using Plonky3 recursion.
//! the four-sender fixture publishes the root proof and all four public spend bodies.
//! proof and transaction sizes must be measured for each configuration.
use crate::{
    sha256_hash::{Digest, InputNote, OutputNote},
    spend_air::{F, Hash, Sha256Spend, Sha256SpendAir, public_values},
};
use anyhow::{Context, Result, ensure};
use p3_circuit_prover::{ConstraintProfile, TablePacking};
use p3_field::PrimeField32;
use p3_recursion::{
    BatchOnly, FriRecursionBackend, Poseidon2Config, ProveNextLayerParams,
    TrustedPreparedAggregation, TrustedPreparedInput, TrustedPreparedSource,
    artifact::{
        ArtifactLimits, CanonicalStatement, ExpectedVerifierArtifact, PortableArtifactExport,
        PortableArtifactImport, TypedArtifactVerifier,
    },
    builtin_config::{
        FriConfigV1, KoalaBearD4Poseidon2BinaryConfig, KoalaBearD4Poseidon2RandomCodewordConfig,
        SuiteIdV1, koala_bear_d4_poseidon2_binary, koala_bear_d4_poseidon2_random_codeword,
    },
    verifier::VerifierLimits,
};
use p3_uni_stark::{Proof as UniProof, prove, verify};
use rand::{SeedableRng, rngs::StdRng};

pub type LeafConfig = KoalaBearD4Poseidon2RandomCodewordConfig<StdRng>;
pub type AggConfig = KoalaBearD4Poseidon2BinaryConfig;
pub type LeafProof = UniProof<LeafConfig>;

/// each leaf has two output slots. a withdrawal uses change and a zero-value slot.
/// the withdrawal request itself is public.
pub const LEAF_OUTPUTS: usize = 2;

/// Local ZK Hiding FRI leaf config:
/// rate 1/32 (`log_blowup = 5`), 22 queries, 18-bit grinding => 128-bit conjectured,
/// plus 4 random codewords for Zero-Knowledge against the untrusted aggregator.
pub fn leaf_descriptor() -> FriConfigV1 {
    FriConfigV1::new(
        SuiteIdV1::KoalaBearD4Poseidon2RandomCodewordFri,
        5,  // log_blowup (rate 1/32)
        4,  // log_final_poly_len
        2,  // max_log_arity
        22, // num_queries (22 * 5 + 18 = 128 bits conjectured)
        0,  // commit_pow_bits
        18, // query_pow_bits
        0,  // input_cap_height
        0,  // commit_cap_height
        4,  // num_random_codewords (ZK blinding for KoalaBear deg-4)
        0,  // salt_elements
    )
}

/// Intermediate recursive aggregation FRI config (non-root tree layers):
/// rate 1/16 (`log_blowup = 4`), 27 queries, arity-8 folding, 20-bit grinding => 128-bit conjectured.
pub fn agg_mid_descriptor() -> FriConfigV1 {
    FriConfigV1::new(
        SuiteIdV1::KoalaBearD4Poseidon2BinaryFri,
        4,  // log_blowup
        4,  // log_final_poly_len
        3,  // max_log_arity
        27, // num_queries (27 * 4 + 20 = 128 bits conjectured)
        0,  // commit_pow_bits
        20, // query_pow_bits
        0,  // input_cap_height
        0,  // commit_cap_height
        0,  // num_random_codewords
        0,  // salt_elements
    )
}

/// Final L1-published recursive aggregation FRI config (root proof):
/// rate 1/64 (`log_blowup = 6`), 18 queries, arity-8 folding, cap height 3, 20-bit grinding
/// => 128-bit conjectured FRI soundness. the carrier checks actual reveal weight.
pub fn agg_root_descriptor() -> FriConfigV1 {
    FriConfigV1::new(
        SuiteIdV1::KoalaBearD4Poseidon2BinaryFri,
        6,  // log_blowup (rate 1/64 -> 18 queries)
        4,  // log_final_poly_len
        3,  // max_log_arity (arity-8 folding)
        18, // num_queries (18 * 6 + 20 = 128 bits conjectured)
        0,  // commit_pow_bits
        20, // query_pow_bits
        3,  // input_cap_height
        3,  // commit_cap_height
        0,  // num_random_codewords
        0,  // salt_elements
    )
}

pub fn artifact_limits() -> ArtifactLimits {
    ArtifactLimits {
        verifier: VerifierLimits {
            max_log_domain_or_degree: 24,
            max_matrix_width: 4096,
            ..VerifierLimits::default()
        },
        max_proof_bytes: 2 * 1024 * 1024,
        max_verifier_bytes: 4 * 1024 * 1024,
        ..ArtifactLimits::default()
    }
}

pub fn make_leaf_config(seed: [u8; 32]) -> Result<LeafConfig> {
    let limits = artifact_limits();
    koala_bear_d4_poseidon2_random_codeword(
        &leaf_descriptor(),
        &limits.verifier,
        StdRng::from_seed(seed),
    )
    .map_err(|e| anyhow::anyhow!("leaf config: {e:?}"))
}

pub fn make_agg_mid_config() -> Result<AggConfig> {
    let limits = artifact_limits();
    koala_bear_d4_poseidon2_binary(&agg_mid_descriptor(), &limits.verifier)
        .map_err(|e| anyhow::anyhow!("agg mid config: {e:?}"))
}

pub fn make_agg_root_config() -> Result<AggConfig> {
    let limits = artifact_limits();
    koala_bear_d4_poseidon2_binary(&agg_root_descriptor(), &limits.verifier)
        .map_err(|e| anyhow::anyhow!("agg root config: {e:?}"))
}

/// Canonical little-endian byte encoding of a KoalaBear public statement.
pub fn encode_statement(pis: &[F]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pis.len() * 4);
    for &x in pis {
        out.extend_from_slice(&x.as_canonical_u32().to_le_bytes());
    }
    out
}

/// One user's local zero-knowledge spend proof + public statement (no secrets attached).
#[derive(serde::Serialize, serde::Deserialize)]
pub struct LocalSpendProof {
    pub public_inputs: Vec<F>,
    pub proof: LeafProof,
}

/// Prove one user's pure-SHA-256 spend (transfer or withdrawal) locally with ZK Hiding FRI.
pub fn prove_local_spend(
    root: &Digest,
    spend: &Sha256Spend,
    memo_hash: &Hash,
    input: &InputNote,
    outputs: &[OutputNote],
    entropy: [u8; 32],
) -> Result<LocalSpendProof> {
    ensure!(
        outputs.len() == LEAF_OUTPUTS && spend.commitments.len() == LEAF_OUTPUTS,
        "recursive leaf expects {LEAF_OUTPUTS} outputs"
    );
    let air = Sha256SpendAir::new(LEAF_OUTPUTS)?;
    let exit_total = spend
        .fee
        .checked_add(spend.payout_sats)
        .context("exit total overflow")?;
    let trace = air.trace(input, outputs, exit_total)?;
    let pis = public_values(root, spend, memo_hash)?;
    let cfg = make_leaf_config(entropy)?;
    let proof = prove(&cfg, &air, trace, &pis)
        .map_err(|e| anyhow::anyhow!("local ZK spend prover failed: {e:?}"))?;
    verify(&cfg, &air, &proof, &pis)
        .map_err(|e| anyhow::anyhow!("local ZK spend self-check failed: {e:?}"))?;
    Ok(LocalSpendProof {
        public_inputs: pis,
        proof,
    })
}

/// serialized root proof, public statement and verifier for this tree.
#[derive(Clone)]
pub struct AggregatedBundle {
    pub num_spends: usize,
    pub verifier_bytes: Vec<u8>,
    pub proof_bytes: Vec<u8>,
    pub statement: Vec<F>,
}

impl AggregatedBundle {
    /// Independently verify the portable aggregated proof against an externally supplied
    /// `expected_statement` (computed from on-chain SHA-256 roots and spend bodies) and
    /// pinned `expected_verifier_bytes` (`verifier_id`).
    pub fn verify_portable(
        verifier_bytes: &[u8],
        expected_verifier_bytes: &[u8],
        proof_bytes: &[u8],
        expected_statement: &[F],
    ) -> Result<()> {
        let limits = artifact_limits();
        let typed = TypedArtifactVerifier::<AggConfig>::decode_with_config(
            make_agg_root_config()?,
            verifier_bytes,
            ExpectedVerifierArtifact::from_trusted_bytes(expected_verifier_bytes),
            limits,
        )
        .map_err(|e| anyhow::anyhow!("decode aggregated verifier: {e:?}"))?;
        let stmt_bytes = encode_statement(expected_statement);
        typed
            .import_proof(
                proof_bytes,
                CanonicalStatement::new(&stmt_bytes, expected_statement.len()),
            )
            .map_err(|e| anyhow::anyhow!("verify aggregated proof: {e:?}"))?;
        Ok(())
    }
}

/// fold a power-of-two batch of local proofs and their public statements.
pub fn aggregate_tree(leaves: &[LocalSpendProof]) -> Result<AggregatedBundle> {
    let n = leaves.len();
    ensure!(
        n >= 2 && n.is_power_of_two(),
        "batch size must be a power of two >= 2, got {n}"
    );
    let air = Sha256SpendAir::new(LEAF_OUTPUTS)?;
    let leaf_verify_cfg = make_leaf_config([0u8; 32])?;
    let fri_backend = FriRecursionBackend::<16, 8, _>::new(Poseidon2Config::KOALA_BEAR_D4_W16)
        .for_extension_degree::<4>();
    let params = ProveNextLayerParams {
        table_packing: TablePacking::new(2, 2).with_min_trace_height(32),
        constraint_profile: ConstraintProfile::RecursionOptimized,
    };
    let limits = artifact_limits();

    // Layer 1: fold N ZK Hiding FRI leaves -> N/2 BatchStark proofs (prepared once).
    let l1_is_root = n == 2;
    let l1_out_cfg = if l1_is_root {
        make_agg_root_config()?
    } else {
        make_agg_mid_config()?
    };
    let l1_owner = TrustedPreparedAggregation::<
        LeafConfig,
        AggConfig,
        Sha256SpendAir,
        Sha256SpendAir,
        _,
        4,
    >::new(
        TrustedPreparedSource::UniStark {
            config: leaf_verify_cfg.clone(),
            air: &air,
            preprocessed_commit: None,
            proof: &leaves[0].proof,
            public_inputs: &leaves[0].public_inputs,
        },
        TrustedPreparedSource::UniStark {
            config: leaf_verify_cfg,
            air: &air,
            preprocessed_commit: None,
            proof: &leaves[1].proof,
            public_inputs: &leaves[1].public_inputs,
        },
        l1_out_cfg,
        fri_backend.clone(),
        params.clone(),
    )
    .map_err(|e| anyhow::anyhow!("prepare L1 aggregator: {e:?}"))?;

    let mut cur_verifier = l1_owner.verifier();
    let mut cur_layer = Vec::with_capacity(n / 2);
    for [left, right] in leaves.as_chunks::<2>().0 {
        let mut stmt = left.public_inputs.clone();
        stmt.extend_from_slice(&right.public_inputs);
        let out = l1_owner
            .prove(
                TrustedPreparedInput::UniStark {
                    proof: &left.proof,
                    public_inputs: &left.public_inputs,
                },
                TrustedPreparedInput::UniStark {
                    proof: &right.proof,
                    public_inputs: &right.public_inputs,
                },
            )
            .map_err(|e| anyhow::anyhow!("prove L1 pair: {e:?}"))?;
        cur_verifier
            .verify(&out.0, &stmt)
            .map_err(|e| anyhow::anyhow!("verify L1 pair: {e:?}"))?;
        cur_layer.push((out.0, stmt));
    }
    drop(l1_owner);

    // Layer 2..k: fold binary tree until ONE single root proof remains.
    let mut depth = 2usize;
    while cur_layer.len() > 1 {
        let is_root = cur_layer.len() == 2;
        let out_cfg = if is_root {
            make_agg_root_config()?
        } else {
            make_agg_mid_config()?
        };
        let owner =
            TrustedPreparedAggregation::<AggConfig, AggConfig, BatchOnly, BatchOnly, _, 4>::new(
                TrustedPreparedSource::BatchStark {
                    verifier: cur_verifier.clone(),
                    proof: &cur_layer[0].0,
                    statement: &cur_layer[0].1,
                },
                TrustedPreparedSource::BatchStark {
                    verifier: cur_verifier,
                    proof: &cur_layer[1].0,
                    statement: &cur_layer[1].1,
                },
                out_cfg,
                fri_backend.clone(),
                params.clone(),
            )
            .map_err(|e| anyhow::anyhow!("prepare L{depth} aggregator: {e:?}"))?;

        let next_verifier = owner.verifier();
        let mut next_layer = Vec::with_capacity(cur_layer.len() / 2);
        for [left, right] in cur_layer.as_chunks::<2>().0 {
            let mut stmt = left.1.clone();
            stmt.extend_from_slice(&right.1);
            let out = owner
                .prove(
                    TrustedPreparedInput::BatchStark {
                        proof: &left.0,
                        statement: &left.1,
                    },
                    TrustedPreparedInput::BatchStark {
                        proof: &right.0,
                        statement: &right.1,
                    },
                )
                .map_err(|e| anyhow::anyhow!("prove L{depth} pair: {e:?}"))?;
            next_verifier
                .verify(&out.0, &stmt)
                .map_err(|e| anyhow::anyhow!("verify L{depth} pair: {e:?}"))?;
            next_layer.push((out.0, stmt));
        }
        cur_verifier = next_verifier;
        cur_layer = next_layer;
        depth += 1;
    }

    let (root_proof, root_stmt) = cur_layer.pop().context("missing root proof")?;
    let verifier_bytes = cur_verifier
        .encode_verifier_artifact(limits)
        .map_err(|e| anyhow::anyhow!("encode root verifier: {e:?}"))?;
    let proof_bytes = cur_verifier
        .encode_proof_artifact(&root_proof, limits)
        .map_err(|e| anyhow::anyhow!("encode root proof: {e:?}"))?;
    Ok(AggregatedBundle {
        num_spends: n,
        verifier_bytes,
        proof_bytes,
        statement: root_stmt,
    })
}
