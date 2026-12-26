//! Canonical state hash profiles and interchangeable STARK verifiers.
//!
//! State representation (`Profile`: note commitments, 20-level Merkle tree, nullifiers)
//! is decoupled from the proof system (`Verifier`). Multiple verifiers can operate on
//! the exact same pure-SHA-256 state tree under a deterministic block-height schedule
//! (`VerifierSchedule`) with zero coin migration.
use crate::{
    ASSET, Hash, Spend, hash, hash_bytes, sha256_hash,
    sha256_spend::{self, SHA256_V1_PARAMS, SHA256_V2_PARAMS, Sha256Spend},
    spend,
    stark::{PROVER_ENTROPY_BYTES, SecurityBits},
};
use anyhow::{Result, ensure};

pub type Digest32 = [u8; 32];

/// Canonical note/tree/nullifier hash function of a shielded pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Profile {
    /// Compact width-16 Poseidon2 (Davies-Meyer) state tree.
    Poseidon2,
    /// Pure FIPS 180-4 SHA-256 state tree — zero algebraic hashes.
    Sha256,
}

/// Interchangeable STARK proof system operating over a `Profile` state tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verifier {
    /// Width-16 Poseidon2-16 FRI STARK (~50 KB proof).
    Poseidon2V1,
    /// Pure SHA-256 FRI STARK v1 (rate 1/64, 18 queries, 22-bit grinding, ~102 KB).
    Sha256V1,
    /// Pure SHA-256 FRI STARK v2 (rate 1/128, 16 queries, 20-bit grinding, ~91 KB).
    /// Spends directly from the exact same `Profile::Sha256` Merkle tree as `Sha256V1`.
    Sha256V2,
}

/// Deterministic block-height activation/sunset window for one verifier on a pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifierWindow {
    pub verifier: Verifier,
    /// Inclusive first Bitcoin block height where `verifier` is accepted.
    pub activate_height: u32,
    /// Exclusive first Bitcoin block height where `verifier` is no longer accepted.
    pub sunset_height: Option<u32>,
}

/// Deterministic verifier upgrade schedule bound to a single canonical state hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierSchedule {
    state: Profile,
    windows: Vec<VerifierWindow>,
}

impl VerifierSchedule {
    pub fn single(verifier: Verifier) -> Self {
        Self {
            state: verifier.profile(),
            windows: vec![VerifierWindow {
                verifier,
                activate_height: 0,
                sunset_height: None,
            }],
        }
    }

    pub fn new(state: Profile, windows: Vec<VerifierWindow>) -> Result<Self> {
        ensure!(!windows.is_empty(), "empty verifier schedule");
        for w in &windows {
            ensure!(
                w.verifier.profile() == state,
                "verifier {} does not match pool state {}",
                w.verifier.name(),
                state.name()
            );
            if let Some(sunset) = w.sunset_height {
                ensure!(
                    w.activate_height < sunset,
                    "invalid verifier window for {}: {}..{}",
                    w.verifier.name(),
                    w.activate_height,
                    sunset
                );
            }
        }
        Ok(Self { state, windows })
    }

    pub fn state(&self) -> Profile {
        self.state
    }

    pub fn windows(&self) -> &[VerifierWindow] {
        &self.windows
    }

    pub fn is_active(&self, verifier: Verifier, height: u32) -> bool {
        verifier.profile() == self.state
            && self.windows.iter().any(|w| {
                w.verifier == verifier
                    && height >= w.activate_height
                    && w.sunset_height.is_none_or(|s| height < s)
            })
    }

    pub fn verify_active(&self, verifier: Verifier, height: u32) -> Result<()> {
        ensure!(
            verifier.profile() == self.state,
            "verifier {} does not match pool state {}",
            verifier.name(),
            self.state.name()
        );
        let matching: Vec<_> = self
            .windows
            .iter()
            .filter(|w| w.verifier == verifier)
            .collect();
        ensure!(
            !matching.is_empty(),
            "verifier {} not registered for pool",
            verifier.name()
        );
        if matching
            .iter()
            .any(|w| height >= w.activate_height && w.sunset_height.is_none_or(|s| height < s))
        {
            return Ok(());
        }
        if matching.iter().all(|w| height < w.activate_height) {
            let min_start = matching
                .iter()
                .map(|w| w.activate_height)
                .min()
                .unwrap_or(0);
            anyhow::bail!(
                "verifier {} not active until height {min_start} (got {height})",
                verifier.name()
            );
        }
        anyhow::bail!("verifier {} sunset before height {height}", verifier.name());
    }
}

#[derive(Clone, Debug)]
pub struct PathStep {
    pub sibling: Digest32,
    pub right: bool,
}

#[derive(Clone, Debug)]
pub struct InputNote {
    pub value: u64,
    pub sk: Digest32,
    pub blinding: Digest32,
    pub path: Vec<PathStep>,
}

#[derive(Clone, Debug)]
pub struct OutputNote {
    pub value: u64,
    pub owner: Digest32,
    pub blinding: Digest32,
}

impl Verifier {
    pub fn id(self) -> Hash {
        match self {
            Self::Poseidon2V1 => hash_bytes(b"verifier", &[b"poseidon2-16/v1"]),
            Self::Sha256V1 => hash_bytes(b"verifier", &[b"sha256-only/v1"]),
            Self::Sha256V2 => hash_bytes(b"verifier", &[b"sha256-only/v2"]),
        }
    }

    pub fn from_id(id: &Hash) -> Option<Self> {
        if *id == Self::Poseidon2V1.id() {
            Some(Self::Poseidon2V1)
        } else if *id == Self::Sha256V1.id() {
            Some(Self::Sha256V1)
        } else if *id == Self::Sha256V2.id() {
            Some(Self::Sha256V2)
        } else {
            None
        }
    }

    pub fn profile(self) -> Profile {
        match self {
            Self::Poseidon2V1 => Profile::Poseidon2,
            Self::Sha256V1 | Self::Sha256V2 => Profile::Sha256,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Poseidon2V1 => "poseidon2-16/v1",
            Self::Sha256V1 => "sha256-only/v1",
            Self::Sha256V2 => "sha256-only/v2",
        }
    }

    pub fn security_report(self, num_outputs: usize) -> Result<SecurityBits> {
        match self {
            Self::Poseidon2V1 => spend::security_report(num_outputs),
            Self::Sha256V1 => sha256_spend::security_report_with(SHA256_V1_PARAMS, num_outputs),
            Self::Sha256V2 => sha256_spend::security_report_with(SHA256_V2_PARAMS, num_outputs),
        }
    }

    pub(crate) fn prove(
        self,
        root: &Digest32,
        s: &Spend,
        memo_hash: Hash,
        input: &InputNote,
        outputs: &[OutputNote],
        entropy: &[u8; PROVER_ENTROPY_BYTES],
    ) -> Result<Vec<u8>> {
        match self {
            Self::Poseidon2V1 => {
                let root = hash::digest_from_bytes(root)?;
                let path = input
                    .path
                    .iter()
                    .map(|st| {
                        Ok(hash::PathStep {
                            sibling: hash::digest_from_bytes(&st.sibling)?,
                            right: st.right,
                        })
                    })
                    .collect::<Result<_>>()?;
                let p_in = hash::InputNote {
                    value: input.value,
                    sk: hash::digest_from_bytes(&input.sk)?,
                    blinding: hash::digest_from_bytes(&input.blinding)?,
                    path,
                };
                let p_out = outputs
                    .iter()
                    .map(|o| {
                        Ok(hash::OutputNote {
                            value: o.value,
                            owner: hash::digest_from_bytes(&o.owner)?,
                            blinding: hash::digest_from_bytes(&o.blinding)?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                spend::prove(root, s, memo_hash, &p_in, &p_out, entropy)
            }
            Self::Sha256V1 | Self::Sha256V2 => {
                let params = match self {
                    Self::Sha256V1 => SHA256_V1_PARAMS,
                    Self::Sha256V2 => SHA256_V2_PARAMS,
                    Self::Poseidon2V1 => unreachable!(),
                };
                let path = input
                    .path
                    .iter()
                    .map(|st| sha256_hash::PathStep {
                        sibling: st.sibling,
                        right: st.right,
                    })
                    .collect();
                let s_in = sha256_hash::InputNote {
                    value: input.value,
                    sk: input.sk,
                    blinding: input.blinding,
                    path,
                };
                let s_out: Vec<_> = outputs
                    .iter()
                    .map(|o| sha256_hash::OutputNote {
                        value: o.value,
                        owner: o.owner,
                        blinding: o.blinding,
                    })
                    .collect();
                let ss = Sha256Spend {
                    anchor: s.anchor,
                    nullifier: s.nullifier,
                    fee: s.fee,
                    payout_sats: s.payout.map_or(0, |p| p.sats),
                    payout_recipient: s.payout.map_or([0u8; 32], |p| p.recipient),
                    commitments: s.notes.iter().map(|n| n.commitment).collect(),
                };
                sha256_spend::prove_with(params, root, &ss, &memo_hash, &s_in, &s_out, entropy)
            }
        }
    }

    pub(crate) fn verify(
        self,
        root: &Digest32,
        s: &Spend,
        memo_hash: Hash,
        proof: &[u8],
    ) -> Result<()> {
        match self {
            Self::Poseidon2V1 => {
                let root = hash::digest_from_bytes(root)?;
                spend::verify(root, s, memo_hash, proof)
            }
            Self::Sha256V1 | Self::Sha256V2 => {
                let params = match self {
                    Self::Sha256V1 => SHA256_V1_PARAMS,
                    Self::Sha256V2 => SHA256_V2_PARAMS,
                    Self::Poseidon2V1 => unreachable!(),
                };
                let ss = Sha256Spend {
                    anchor: s.anchor,
                    nullifier: s.nullifier,
                    fee: s.fee,
                    payout_sats: s.payout.map_or(0, |p| p.sats),
                    payout_recipient: s.payout.map_or([0u8; 32], |p| p.recipient),
                    commitments: s.notes.iter().map(|n| n.commitment).collect(),
                };
                sha256_spend::verify_with(params, root, &ss, &memo_hash, proof)
            }
        }
    }
}

impl Profile {
    pub fn default_verifier(self) -> Verifier {
        match self {
            Self::Poseidon2 => Verifier::Poseidon2V1,
            Self::Sha256 => Verifier::Sha256V1,
        }
    }

    /// Canonical identifier for the pool's note/Merkle state hash (independent of prover version).
    pub fn state_id(self) -> Hash {
        match self {
            Self::Poseidon2 => hash_bytes(b"state-hash", &[b"poseidon2-16"]),
            Self::Sha256 => hash_bytes(b"state-hash", &[b"sha256"]),
        }
    }

    pub fn verifier_id(self) -> Hash {
        self.default_verifier().id()
    }

    pub fn from_verifier_id(id: &Hash) -> Option<Self> {
        Verifier::from_id(id).map(Verifier::profile)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Poseidon2 => "poseidon2-16",
            Self::Sha256 => "sha256-only",
        }
    }

    pub fn validate_digest(self, bytes: &Digest32) -> Result<Digest32> {
        match self {
            Self::Poseidon2 => {
                let _ = hash::digest_from_bytes(bytes)?;
                Ok(*bytes)
            }
            Self::Sha256 => Ok(*bytes),
        }
    }

    pub fn digest_from_uniform(self, seed: &[u8; 64]) -> Digest32 {
        match self {
            Self::Poseidon2 => hash::digest_to_bytes(&hash::digest_from_uniform(seed)),
            Self::Sha256 => hash_bytes(b"sha256-key", &[seed]),
        }
    }

    pub fn compress(self, left: &Digest32, right: &Digest32) -> Result<Digest32> {
        match self {
            Self::Poseidon2 => {
                let l = hash::digest_from_bytes(left)?;
                let r = hash::digest_from_bytes(right)?;
                Ok(hash::digest_to_bytes(&hash::compress(&l, &r)))
            }
            Self::Sha256 => Ok(sha256_hash::compress(left, right)),
        }
    }

    pub fn owner(self, sk: &Digest32) -> Result<Digest32> {
        match self {
            Self::Poseidon2 => {
                let sk = hash::digest_from_bytes(sk)?;
                Ok(hash::digest_to_bytes(&hash::owner(&sk)))
            }
            Self::Sha256 => Ok(sha256_hash::owner(sk)),
        }
    }

    pub fn hidden_owner(self, owner: &Digest32, blinding: &Digest32) -> Result<Digest32> {
        match self {
            Self::Poseidon2 => {
                let o = hash::digest_from_bytes(owner)?;
                let b = hash::digest_from_bytes(blinding)?;
                Ok(hash::digest_to_bytes(&hash::hidden_owner(&o, &b)))
            }
            Self::Sha256 => Ok(sha256_hash::hidden_owner(owner, blinding)),
        }
    }

    pub fn commitment_from_hidden(self, value: u64, hidden: &Digest32) -> Result<Digest32> {
        match self {
            Self::Poseidon2 => {
                let h = hash::digest_from_bytes(hidden)?;
                Ok(hash::digest_to_bytes(&hash::commitment_from_hidden(
                    value, ASSET, &h,
                )?))
            }
            Self::Sha256 => sha256_hash::commitment_from_hidden(value, ASSET, hidden),
        }
    }

    pub fn commitment(self, value: u64, owner: &Digest32, blinding: &Digest32) -> Result<Digest32> {
        match self {
            Self::Poseidon2 => {
                let o = hash::digest_from_bytes(owner)?;
                let b = hash::digest_from_bytes(blinding)?;
                Ok(hash::digest_to_bytes(&hash::commitment(
                    value, ASSET, &o, &b,
                )?))
            }
            Self::Sha256 => sha256_hash::commitment(value, ASSET, owner, blinding),
        }
    }

    pub fn nullifier(self, cm: &Digest32, sk: &Digest32) -> Result<Digest32> {
        match self {
            Self::Poseidon2 => {
                let cm = hash::digest_from_bytes(cm)?;
                let sk = hash::digest_from_bytes(sk)?;
                Ok(hash::digest_to_bytes(&hash::nullifier(&cm, &sk)))
            }
            Self::Sha256 => Ok(sha256_hash::nullifier(cm, sk)),
        }
    }

    pub fn security_report(self, num_outputs: usize) -> Result<SecurityBits> {
        self.default_verifier().security_report(num_outputs)
    }
}
