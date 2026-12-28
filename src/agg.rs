//! binary aggregation of local spend proofs using Plonky3 recursion.
//! the root proof covers the ordered public spend bodies in a batch.
//! proof and transaction sizes must be measured for each configuration.
use crate::{
    sha256_hash::{Digest, InputNote, OutputNote},
    spend_air::{F, Hash, Sha256Spend, Sha256SpendAir, public_values},
    statement,
};
use anyhow::{Context, Result, ensure};
use p3_circuit_prover::{BatchStarkProof, CircuitVerifier, ConstraintProfile, TablePacking};
use p3_field::PrimeField32;
use p3_recursion::{
    BatchOnly, FriRecursionBackend, FriRecursionBackendForExt, Poseidon2Config,
    ProveNextLayerParams, TrustedPreparedAggregation, TrustedPreparedInput, TrustedPreparedSource,
    artifact::{
        ArtifactLimits, CanonicalStatement, ExpectedVerifierArtifact, PortableArtifactExport,
        PortableVerifier,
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

/// Two private deliveries per payment. Terminal claims have no delivery.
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

/// A choice of final merge and transport. All profiles use the same
/// private spends, intermediate proofs and ordered public statement.
/// Dense shares Compact's verifier and changes only its wire encoding.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Root {
    Balanced,
    Compact,
    Dense,
}

#[derive(Clone, Copy)]
enum Layer {
    Inner,
    Final(Root),
}

impl Layer {
    fn config(self) -> Result<AggConfig> {
        let desc = match self {
            Self::Inner => agg_mid_descriptor(),
            Self::Final(root) => root.descriptor(),
        };
        koala_bear_d4_poseidon2_binary(&desc, &artifact_limits().verifier)
            .map_err(|e| anyhow::anyhow!("aggregation config: {e:?}"))
    }

    fn packing(self) -> TablePacking {
        match self {
            Self::Final(Root::Compact | Root::Dense) => {
                TablePacking::new(1, 2).with_min_trace_height(2048)
            }
            _ => TablePacking::new(2, 2).with_min_trace_height(32),
        }
    }
}

impl Root {
    pub fn descriptor(self) -> FriConfigV1 {
        // Keep the same conjectured FRI target. Neither this arithmetic
        // nor a successful round establishes end-to-end security.
        let (rate, last, queries, grind, cap) = match self {
            Self::Balanced => (6, 4, 18, 20, 3),
            Self::Compact | Self::Dense => (7, 5, 15, 23, 0),
        };
        FriConfigV1::new(
            SuiteIdV1::KoalaBearD4Poseidon2BinaryFri,
            rate,
            last,
            3,
            queries,
            0,
            grind,
            cap,
            cap,
            0,
            0,
        )
    }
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

/// Canonical little-endian byte encoding of a KoalaBear public statement.
pub fn encode_statement(pis: &[F]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pis.len() * 4);
    for &x in pis {
        out.extend_from_slice(&x.as_canonical_u32().to_le_bytes());
    }
    out
}

/// Every node merges verified proofs of the same relation. Keep relation and
/// arity separate from the number of real transactions in the public list.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Shape {
    Transfer,
    Withdrawal,
    CombinedWithdrawal,
    CombinedTransfer,
}

impl Shape {
    pub const ALL: [Self; 4] = [
        Self::Transfer,
        Self::Withdrawal,
        Self::CombinedWithdrawal,
        Self::CombinedTransfer,
    ];

    pub fn is_payment(self) -> bool {
        self.dimensions().1 == LEAF_OUTPUTS
    }

    pub fn from_counts(inputs: usize, outputs: usize) -> Result<Self> {
        match (inputs, outputs) {
            (1, LEAF_OUTPUTS) => Ok(Self::Transfer),
            (2, LEAF_OUTPUTS) => Ok(Self::CombinedTransfer),
            (1, 0) => Ok(Self::Withdrawal),
            (2, 0) => Ok(Self::CombinedWithdrawal),
            _ => anyhow::bail!("unsupported recursive spend shape"),
        }
    }

    pub fn dimensions(self) -> (usize, usize) {
        match self {
            Self::Transfer => (1, LEAF_OUTPUTS),
            Self::CombinedTransfer => (2, LEAF_OUTPUTS),
            Self::Withdrawal => (1, 0),
            Self::CombinedWithdrawal => (2, 0),
        }
    }

    fn air(self) -> Result<Sha256SpendAir> {
        let (m, n) = self.dimensions();
        Sha256SpendAir::new_multi(m, n)
    }
}

/// One user's local proof and public fields. No secret opening is sent to the merger.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct LocalSpendProof {
    pub shape: Shape,
    pub public_inputs: Vec<F>,
    pub proof: LeafProof,
}

impl LocalSpendProof {
    fn input(&self) -> TrustedPreparedInput<'_, LeafConfig> {
        TrustedPreparedInput::UniStark {
            proof: &self.proof,
            public_inputs: &self.public_inputs,
        }
    }
}

pub fn prove_local_spend(
    root: &Digest,
    spend: &Sha256Spend,
    memo_hash: &Hash,
    inputs: &[InputNote],
    outputs: &[OutputNote],
    entropy: [u8; 32],
) -> Result<LocalSpendProof> {
    ensure!(
        outputs.len() == spend.commitments.len()
            && inputs.len() == 1 + usize::from(spend.second_nullifier.is_some()),
        "recursive input or output count changed"
    );
    let shape = Shape::from_counts(inputs.len(), outputs.len())?;
    let air = shape.air()?;
    let exit_total = spend
        .fee
        .checked_add(spend.payout_sats)
        .context("exit total overflow")?;
    let trace = air.trace_multi(inputs, outputs, exit_total)?;
    let pis = public_values(root, spend, memo_hash)?;
    let cfg = make_leaf_config(entropy)?;
    let proof = prove(&cfg, &air, trace, &pis)
        .map_err(|e| anyhow::anyhow!("local ZK spend prover failed: {e:?}"))?;
    verify(&cfg, &air, &proof, &pis)
        .map_err(|e| anyhow::anyhow!("local ZK spend self-check failed: {e:?}"))?;
    Ok(LocalSpendProof {
        shape,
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
        let verifier = PortableVerifier::decode(
            verifier_bytes,
            ExpectedVerifierArtifact::from_trusted_bytes(expected_verifier_bytes),
            limits,
        )
        .map_err(|e| anyhow::anyhow!("decode aggregated verifier: {e:?}"))?;
        let stmt_bytes = encode_statement(expected_statement);
        verifier
            .verify_encoded(
                proof_bytes,
                CanonicalStatement::new(&stmt_bytes, expected_statement.len()),
            )
            .map_err(|e| anyhow::anyhow!("verify aggregated proof: {e:?}"))?;
        Ok(())
    }
}

type Backend = FriRecursionBackendForExt<4>;
type Verifier = CircuitVerifier<AggConfig>;
type LeafMerger<'a> = TrustedPreparedAggregation<
    'a,
    'a,
    LeafConfig,
    AggConfig,
    Sha256SpendAir,
    Sha256SpendAir,
    Backend,
    4,
>;
type BranchMerger = TrustedPreparedAggregation<
    'static,
    'static,
    AggConfig,
    AggConfig,
    BatchOnly,
    BatchOnly,
    Backend,
    4,
>;
const PERM: Poseidon2Config = Poseidon2Config::KOALA_BEAR_D4_W16;

struct Branch {
    proof: BatchStarkProof<AggConfig>,
    statement: Vec<F>,
}

impl Branch {
    fn input(&self) -> TrustedPreparedInput<'_, AggConfig> {
        TrustedPreparedInput::BatchStark {
            proof: &self.proof,
            statement: &self.statement,
        }
    }

    fn checked(
        verifier: &Verifier,
        proof: BatchStarkProof<AggConfig>,
        level: usize,
        left: &[F],
        right: &[F],
    ) -> Result<Self> {
        let statement = statement::merge(level, left, right);
        verifier
            .verify(&proof, &statement)
            .map_err(|e| anyhow::anyhow!("verify aggregation layer {level}: {e:?}"))?;
        Ok(Self { proof, statement })
    }
}

fn settings(layer: Layer) -> (Backend, ProveNextLayerParams) {
    (
        FriRecursionBackend::<16, 8, _>::new(PERM).for_extension_degree::<4>(),
        ProveNextLayerParams {
            table_packing: layer.packing(),
            constraint_profile: ConstraintProfile::RecursionOptimized,
        },
    )
}

fn leaf_merger<'a>(
    air: &'a Sha256SpendAir,
    sample: &LocalSpendProof,
    layer: Layer,
) -> Result<LeafMerger<'a>> {
    let (backend, params) = settings(layer);
    let cfg = make_leaf_config([0; 32])?;
    let child = || TrustedPreparedSource::UniStark {
        config: cfg.clone(),
        air,
        preprocessed_commit: None,
        proof: &sample.proof,
        public_inputs: &sample.public_inputs,
    };
    LeafMerger::new_hashed(
        child(),
        child(),
        layer.config()?,
        backend,
        params,
        PERM,
        statement::node_tag(1),
    )
    .map_err(|e| anyhow::anyhow!("prepare spend pair: {e:?}"))
}

fn branch_merger(
    verifier: &Verifier,
    sample: &Branch,
    level: usize,
    layer: Layer,
) -> Result<BranchMerger> {
    let (backend, params) = settings(layer);
    let child = || TrustedPreparedSource::BatchStark {
        verifier: verifier.clone(),
        proof: &sample.proof,
        statement: &sample.statement,
    };
    BranchMerger::new_hashed(
        child(),
        child(),
        layer.config()?,
        backend,
        params,
        PERM,
        statement::node_tag(level),
    )
    .map_err(|e| anyhow::anyhow!("prepare aggregation layer {level}: {e:?}"))
}

fn merge_leaves(
    owner: &LeafMerger<'_>,
    verifier: &Verifier,
    left: &LocalSpendProof,
    right: &LocalSpendProof,
) -> Result<Branch> {
    let proof = owner
        .prove(left.input(), right.input())
        .map_err(|e| anyhow::anyhow!("merge spend proofs: {e:?}"))?;
    Branch::checked(
        verifier,
        proof.0,
        1,
        &left.public_inputs,
        &right.public_inputs,
    )
}

fn merge_branches(
    owner: &BranchMerger,
    verifier: &Verifier,
    level: usize,
    left: &Branch,
    right: &Branch,
) -> Result<Branch> {
    let proof = owner
        .prove(left.input(), right.input())
        .map_err(|e| anyhow::anyhow!("merge layer {level}: {e:?}"))?;
    Branch::checked(verifier, proof.0, level, &left.statement, &right.statement)
}

fn verifier_bytes(v: &Verifier) -> Result<Vec<u8>> {
    v.encode_verifier_artifact(artifact_limits())
        .map_err(|e| anyhow::anyhow!("encode verifier: {e:?}"))
}

/// Compile trusted verifier material from a local sample of a known relation.
/// Only the setup tool calls this. Readers never derive trust from a publisher.
/// The sample is reused to instantiate each level, without paying for a full
/// tree of identical children. These proofs never enter a payment transcript.
pub fn compile_verifiers(profile: Root, sample: &LocalSpendProof) -> Result<Vec<Pin>> {
    let shape = sample.shape;
    let air = shape.air()?;
    let mut pins = vec![Pin::new(
        shape,
        2,
        &leaf_merger(&air, sample, Layer::Final(profile))?.verifier(),
    )?];
    let owner = leaf_merger(&air, sample, Layer::Inner)?;
    let mut verifier = owner.verifier();
    let mut branch = merge_leaves(&owner, &verifier, sample, sample)?;
    drop(owner);
    for level in 2..=statement::MAX_LEAVES.ilog2() as usize {
        let width = 1 << level;
        let root = branch_merger(&verifier, &branch, level, Layer::Final(profile))?;
        pins.push(Pin::new(shape, width, &root.verifier())?);
        drop(root);
        if width == statement::MAX_LEAVES {
            break;
        }
        let owner = branch_merger(&verifier, &branch, level, Layer::Inner)?;
        verifier = owner.verifier();
        branch = merge_branches(&owner, &verifier, level, &branch, &branch)?;
    }
    Ok(pins)
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub shape: Shape,
    pub width: usize,
    pub verifier: String,
}
impl Pin {
    fn new(shape: Shape, width: usize, v: &Verifier) -> Result<Self> {
        Ok(Self {
            shape,
            width,
            verifier: hex::encode(verifier_bytes(v)?),
        })
    }
}

/// Fold the ordered real spends. The last node of an odd layer pairs with
/// itself. The statement, duplicate-marker check and debits use the same list.
pub fn aggregate_tree(profile: Root, leaves: &[LocalSpendProof]) -> Result<AggregatedBundle> {
    let n = leaves.len();
    let width = statement::width(n)?;
    let shape = leaves[0].shape;
    ensure!(
        leaves.iter().all(|l| l.shape == shape),
        "mixed proof relations"
    );
    let air = shape.air()?;
    let output = |root| {
        if root {
            Layer::Final(profile)
        } else {
            Layer::Inner
        }
    };
    let owner = leaf_merger(&air, &leaves[0], output(width == 2))?;
    let mut verifier = owner.verifier();
    let mut layer = leaves
        .chunks(2)
        .map(|pair| merge_leaves(&owner, &verifier, &pair[0], pair.last().unwrap()))
        .collect::<Result<Vec<_>>>()?;
    drop(owner);
    for level in 2..=width.ilog2() as usize {
        let owner = branch_merger(&verifier, &layer[0], level, output(layer.len() == 2))?;
        verifier = owner.verifier();
        layer = layer
            .chunks(2)
            .map(|pair| merge_branches(&owner, &verifier, level, &pair[0], pair.last().unwrap()))
            .collect::<Result<Vec<_>>>()?;
    }
    let root = layer.pop().context("empty aggregation")?;
    let verifier_bytes = verifier_bytes(&verifier)?;
    let proof_bytes = verifier
        .encode_proof_artifact(&root.proof, artifact_limits())
        .map_err(|e| anyhow::anyhow!("encode root proof: {e:?}"))?;
    Ok(AggregatedBundle {
        num_spends: n,
        verifier_bytes,
        proof_bytes,
        statement: root.statement,
    })
}
