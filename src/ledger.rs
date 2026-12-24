//! Pending private transfers and withdrawal requests. The bitcoin reader checks
//! the funding and every final withdrawal against the confirmed transaction.
use crate::{
    agg::{AggregatedBundle, LEAF_OUTPUTS},
    memo::Memo,
    sha256_hash::{ASSET, Digest, MAX_OUTPUTS, NoteTree, commitment_from_hidden},
    single::{SingleVerifier, verify_single},
    spend_air::{F, Hash, Sha256Spend, public_values},
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{OutPoint, consensus::serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{HashMap, HashSet};

pub const MAX_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BATCH_SPENDS: usize = 1024;

fn check_batch_size(count: usize) -> Result<()> {
    ensure!(
        (2..=MAX_BATCH_SPENDS).contains(&count) && count.is_power_of_two(),
        "invalid batch spend count {count}"
    );
    Ok(())
}

pub fn hash_domain(tag: &[u8], parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    h.update(crate::STOCK_DOMAIN);
    h.update(b"/");
    h.update(tag);
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    h.finalize().into()
}

pub fn agg_verifier_id(num_spends: usize, verifier_bytes: &[u8]) -> Hash {
    hash_domain(
        b"agg-verifier",
        &[&(num_spends as u32).to_le_bytes(), verifier_bytes],
    )
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
    let (head, tail) = bytes.split_first_chunk::<N>().context("short field")?;
    *bytes = tail;
    Ok(*head)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedNote {
    pub commitment: Digest,
    pub memo: Memo,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Payout {
    pub sats: u64,
    pub recipient: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositBody {
    pub sats: u64,
    pub hidden: Digest,
    pub memo: Memo,
}

impl DepositBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(1 + 8 + 32 + self.memo.wire_len());
        b.push(0);
        b.extend_from_slice(&self.sats.to_le_bytes());
        b.extend_from_slice(&self.hidden);
        self.memo.encode(&mut b);
        b
    }

    pub fn decode(bytes: &mut &[u8]) -> Result<Self> {
        let sats = u64::from_le_bytes(take(bytes)?);
        ensure!(sats > 0, "zero deposit");
        let hidden = take(bytes)?;
        let memo = Memo::decode(bytes)?;
        Ok(Self { sats, hidden, memo })
    }

    pub fn note(&self) -> Result<SealedNote> {
        Ok(SealedNote {
            commitment: commitment_from_hidden(self.sats, ASSET, &self.hidden)?,
            memo: self.memo.clone(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendBody {
    pub anchor: u32,
    pub nullifier: Digest,
    /// Optional second nullifier for 2-in shielded coin consolidation.
    pub second_nullifier: Option<Digest>,
    pub fee: u64,
    pub payout: Option<Payout>,
    pub notes: Vec<SealedNote>,
}

impl SpendBody {
    pub fn encode(&self) -> Result<Vec<u8>> {
        ensure!(self.notes.len() <= MAX_OUTPUTS, "too many outputs");
        let mut b = Vec::with_capacity(96 + self.notes.len() * 96);
        let kind = match (self.second_nullifier.is_some(), self.payout.is_some()) {
            (false, false) => 1,
            (false, true) => 2,
            (true, false) => 3,
            (true, true) => 4,
        };
        b.push(kind);
        b.extend_from_slice(&self.anchor.to_le_bytes());
        b.extend_from_slice(&self.nullifier);
        if let Some(nf1) = self.second_nullifier {
            b.extend_from_slice(&nf1);
        }
        b.extend_from_slice(&self.fee.to_le_bytes());
        if let Some(p) = self.payout {
            ensure!(p.sats > 0, "zero payout");
            b.extend_from_slice(&p.sats.to_le_bytes());
            b.extend_from_slice(&p.recipient);
        }
        b.push(u8::try_from(self.notes.len())?);
        for n in &self.notes {
            b.extend_from_slice(&n.commitment);
            n.memo.encode(&mut b);
        }
        Ok(b)
    }

    pub fn decode(bytes: &mut &[u8]) -> Result<Self> {
        let [kind] = take(bytes)?;
        ensure!((1..=4).contains(&kind), "unknown spend kind {kind}");
        let has_second = kind == 3 || kind == 4;
        let has_payout = kind == 2 || kind == 4;
        let anchor = u32::from_le_bytes(take(bytes)?);
        let nullifier = take(bytes)?;
        let second_nullifier = if has_second { Some(take(bytes)?) } else { None };
        let fee = u64::from_le_bytes(take(bytes)?);
        let payout = if has_payout {
            let sats = u64::from_le_bytes(take(bytes)?);
            ensure!(sats > 0, "zero payout");
            let recipient = take(bytes)?;
            Some(Payout { sats, recipient })
        } else {
            None
        };
        let [n] = take(bytes)?;
        ensure!((n as usize) <= MAX_OUTPUTS, "too many outputs");
        if payout.is_none() {
            ensure!(n >= 1, "transfer requires at least 1 output");
        }
        let mut notes = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let commitment = take(bytes)?;
            let memo = Memo::decode(bytes)?;
            notes.push(SealedNote { commitment, memo });
        }
        Ok(Self {
            anchor,
            nullifier,
            second_nullifier,
            fee,
            payout,
            notes,
        })
    }

    pub fn binding(&self, pool: Hash) -> Result<Hash> {
        Ok(hash_domain(b"statement", &[&pool, &self.encode()?]))
    }

    pub fn to_air_spend(&self) -> Sha256Spend {
        Sha256Spend {
            anchor: self.anchor,
            nullifier: self.nullifier,
            second_nullifier: self.second_nullifier,
            fee: self.fee,
            payout_sats: self.payout.map_or(0, |p| p.sats),
            payout_recipient: self.payout.map_or([0u8; 32], |p| p.recipient),
            commitments: self.notes.iter().map(|n| n.commitment).collect(),
        }
    }

    pub fn outflow(&self) -> Result<u64> {
        self.fee
            .checked_add(self.payout.map_or(0, |p| p.sats))
            .context("spend outflow overflow")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Envelope {
    /// Tag 0: credit a deposit after the carrier checks the corresponding bitcoin output.
    Deposit(DepositBody),
    /// Tag 1: single-spend proof (`Sha256V1` or `Sha256V2`).
    SingleSpend {
        verifier_id: Hash,
        spend: SpendBody,
        proof: Vec<u8>,
    },
    /// Tag 2: `2^k`-sender recursive STARK batch (transfers + withdrawals mixed).
    AggBatch {
        verifier_id: Hash,
        spends: Vec<SpendBody>,
        proof: Vec<u8>,
    },
}

impl Envelope {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            Self::Deposit(d) => out.extend_from_slice(&d.encode()),
            Self::SingleSpend {
                verifier_id,
                spend,
                proof,
            } => {
                out.push(1);
                out.extend_from_slice(verifier_id);
                let sb = spend.encode()?;
                out.extend_from_slice(&u32::try_from(sb.len())?.to_le_bytes());
                out.extend_from_slice(&sb);
                out.extend_from_slice(&u32::try_from(proof.len())?.to_le_bytes());
                out.extend_from_slice(proof);
            }
            Self::AggBatch {
                verifier_id,
                spends,
                proof,
            } => {
                let n = spends.len();
                check_batch_size(n)?;
                out.push(2);
                out.extend_from_slice(verifier_id);
                out.extend_from_slice(&u16::try_from(n)?.to_le_bytes());
                for s in spends {
                    let sb = s.encode()?;
                    out.extend_from_slice(&u32::try_from(sb.len())?.to_le_bytes());
                    out.extend_from_slice(&sb);
                }
                out.extend_from_slice(&u32::try_from(proof.len())?.to_le_bytes());
                out.extend_from_slice(proof);
            }
        }
        ensure!(out.len() <= MAX_ENVELOPE_BYTES, "oversized envelope");
        Ok(out)
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_ENVELOPE_BYTES, "oversized envelope");
        let [kind] = take(&mut bytes)?;
        let env = match kind {
            0 => Self::Deposit(DepositBody::decode(&mut bytes)?),
            1 => {
                let verifier_id = take(&mut bytes)?;
                let body_len = u32::from_le_bytes(take(&mut bytes)?) as usize;
                ensure!(body_len <= bytes.len(), "truncated single spend body");
                let (mut slice, rest) = bytes.split_at(body_len);
                bytes = rest;
                let spend = SpendBody::decode(&mut slice)?;
                ensure!(slice.is_empty(), "trailing single spend body bytes");
                let proof_len = u32::from_le_bytes(take(&mut bytes)?) as usize;
                ensure!(proof_len == bytes.len(), "single proof length mismatch");
                let proof = bytes.to_vec();
                bytes = &[];
                Self::SingleSpend {
                    verifier_id,
                    spend,
                    proof,
                }
            }
            2 => {
                let verifier_id = take(&mut bytes)?;
                let count = u16::from_le_bytes(take(&mut bytes)?) as usize;
                check_batch_size(count)?;
                let mut spends = Vec::with_capacity(count);
                for _ in 0..count {
                    let len = u32::from_le_bytes(take(&mut bytes)?) as usize;
                    ensure!(len <= bytes.len(), "truncated batch spend body");
                    let (mut slice, rest) = bytes.split_at(len);
                    bytes = rest;
                    let s = SpendBody::decode(&mut slice)?;
                    ensure!(slice.is_empty(), "trailing batch spend body bytes");
                    ensure!(
                        s.notes.len() == LEAF_OUTPUTS,
                        "aggregated leaf must carry {LEAF_OUTPUTS} note slots"
                    );
                    spends.push(s);
                }
                let proof_len = u32::from_le_bytes(take(&mut bytes)?) as usize;
                ensure!(proof_len == bytes.len(), "batch proof length mismatch");
                let proof = bytes.to_vec();
                bytes = &[];
                Self::AggBatch {
                    verifier_id,
                    spends,
                    proof,
                }
            }
            _ => bail!("unknown envelope kind {kind}"),
        };
        ensure!(bytes.is_empty(), "trailing envelope bytes");
        Ok(env)
    }
}

/// Verifier implementation registered in a `VerifierSchedule`.
#[derive(Clone, Debug)]
pub enum RegisteredVerifier {
    Single(SingleVerifier),
    AggTree {
        num_spends: usize,
        verifier_bytes: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
pub struct VerifierEntry {
    pub id: Hash,
    pub label: String,
    pub kind: RegisteredVerifier,
    pub activate_height: u32,
    pub sunset_height: Option<u32>,
}

/// Deterministic block-height activation/sunset schedule across all interchangeable verifiers
/// sharing ONE canonical pure-SHA-256 note tree.
#[derive(Clone, Debug, Default)]
pub struct VerifierSchedule {
    entries: HashMap<Hash, VerifierEntry>,
}

impl VerifierSchedule {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_single(
        &mut self,
        verifier: SingleVerifier,
        activate_height: u32,
        sunset_height: Option<u32>,
    ) -> Result<Hash> {
        if let Some(s) = sunset_height {
            ensure!(activate_height < s, "invalid verifier window");
        }
        let id = verifier.id();
        self.entries.insert(
            id,
            VerifierEntry {
                id,
                label: verifier.name().to_string(),
                kind: RegisteredVerifier::Single(verifier),
                activate_height,
                sunset_height,
            },
        );
        Ok(id)
    }

    pub fn register_agg(
        &mut self,
        num_spends: usize,
        verifier_bytes: Vec<u8>,
        activate_height: u32,
        sunset_height: Option<u32>,
    ) -> Result<Hash> {
        check_batch_size(num_spends)?;
        if let Some(s) = sunset_height {
            ensure!(activate_height < s, "invalid verifier window");
        }
        let id = agg_verifier_id(num_spends, &verifier_bytes);
        self.entries.insert(
            id,
            VerifierEntry {
                id,
                label: format!("sha256-agg-{num_spends}/v1"),
                kind: RegisteredVerifier::AggTree {
                    num_spends,
                    verifier_bytes,
                },
                activate_height,
                sunset_height,
            },
        );
        Ok(id)
    }

    pub fn resolve_active(&self, id: &Hash, height: u32) -> Result<&VerifierEntry> {
        let entry = self
            .entries
            .get(id)
            .context("unknown verifier_id (not registered)")?;
        if height < entry.activate_height {
            bail!(
                "verifier {} not active until height {} (got {height})",
                entry.label,
                entry.activate_height
            );
        }
        if let Some(sunset) = entry.sunset_height
            && height >= sunset
        {
            bail!(
                "verifier {} sunset at height {sunset} (got {height})",
                entry.label
            );
        }
        Ok(entry)
    }
}

/// Unified deterministic pure-SHA-256 ledger (zero wallet secrets).
pub struct Ledger {
    pool: Hash,
    schedule: VerifierSchedule,
    balance: u64,
    payouts: Vec<Payout>,
    batch_fees: u64,
    tree: NoteTree,
    notes: Vec<SealedNote>,
    spent: HashSet<Digest>,
}

impl Ledger {
    pub fn open(
        source: OutPoint,
        deposit: DepositBody,
        schedule: VerifierSchedule,
    ) -> Result<Self> {
        let pool = hash_domain(b"pool", &[&serialize(&source)]);
        let first = deposit.note()?;
        let mut tree = NoteTree::new();
        tree.append(first.commitment)?;
        Ok(Self {
            pool,
            schedule,
            balance: deposit.sats,
            payouts: Vec::new(),
            batch_fees: 0,
            tree,
            notes: vec![first],
            spent: HashSet::new(),
        })
    }

    pub fn pool(&self) -> Hash {
        self.pool
    }

    /// Bind each layer to its funding terms and previously verified envelopes.
    pub(crate) fn bind_payments(&mut self, plan: &[u8]) {
        self.pool = hash_domain(b"clearing", &[&self.pool, plan]);
    }

    pub fn balance(&self) -> u64 {
        self.balance
    }

    pub fn payouts(&self) -> &[Payout] {
        &self.payouts
    }

    pub fn batch_fees(&self) -> u64 {
        self.batch_fees
    }

    pub fn notes(&self) -> &[SealedNote] {
        &self.notes
    }

    pub fn tree(&self) -> &NoteTree {
        &self.tree
    }

    pub fn spent_count(&self) -> usize {
        self.spent.len()
    }

    pub fn is_spent(&self, nf: &Digest) -> bool {
        self.spent.contains(nf)
    }

    /// Deterministically validate and apply an envelope at Bitcoin block `height`.
    pub fn apply_at(&mut self, height: u32, env: &Envelope) -> Result<()> {
        match env {
            Envelope::Deposit(d) => {
                let n = d.note()?;
                let new_bal = self
                    .balance
                    .checked_add(d.sats)
                    .context("deposit overflow")?;
                self.tree.append(n.commitment)?;
                self.notes.push(n);
                self.balance = new_bal;
                Ok(())
            }
            Envelope::SingleSpend {
                verifier_id,
                spend,
                proof,
            } => {
                let entry = self.schedule.resolve_active(verifier_id, height)?;
                let RegisteredVerifier::Single(v) = entry.kind else {
                    bail!("verifier {} is not a single-spend verifier", entry.label);
                };
                ensure!(
                    spend.anchor > 0 && spend.anchor <= self.tree.len(),
                    "bad anchor"
                );
                ensure!(!self.spent.contains(&spend.nullifier), "spent note");
                if let Some(nf1) = spend.second_nullifier {
                    ensure!(nf1 != spend.nullifier, "duplicate nullifier in 2-in spend");
                    ensure!(!self.spent.contains(&nf1), "spent note");
                }
                let outflow = spend.outflow()?;
                let new_bal = self
                    .balance
                    .checked_sub(outflow)
                    .context("unfunded fee or payout")?;
                let root = self.tree.root_at(spend.anchor)?;
                let memo_hash = spend.binding(self.pool)?;
                verify_single(v, &root, &spend.to_air_spend(), &memo_hash, proof)?;

                self.spent.insert(spend.nullifier);
                if let Some(nf1) = spend.second_nullifier {
                    self.spent.insert(nf1);
                }
                for n in &spend.notes {
                    self.tree.append(n.commitment)?;
                    self.notes.push(n.clone());
                }
                self.balance = new_bal;
                self.payouts.extend(spend.payout);
                Ok(())
            }
            Envelope::AggBatch {
                verifier_id,
                spends,
                proof,
            } => {
                let entry = self.schedule.resolve_active(verifier_id, height)?;
                let RegisteredVerifier::AggTree {
                    num_spends,
                    verifier_bytes,
                } = &entry.kind
                else {
                    bail!("verifier {} is not an aggregated verifier", entry.label);
                };
                ensure!(
                    spends.len() == *num_spends,
                    "batch size {} does not match registered verifier size {num_spends}",
                    spends.len()
                );

                let mut batch_nfs = HashSet::with_capacity(spends.len());
                let mut total_outflow = 0u64;
                let mut total_fees = 0u64;
                let mut expected_stmt: Vec<F> = Vec::new();
                for s in spends {
                    ensure!(s.second_nullifier.is_none(), "aggregated leaf expects 1-in");
                    ensure!(s.anchor > 0 && s.anchor <= self.tree.len(), "bad anchor");
                    ensure!(!self.spent.contains(&s.nullifier), "spent note");
                    ensure!(
                        batch_nfs.insert(s.nullifier),
                        "duplicate nullifier in batch"
                    );
                    let root = self.tree.root_at(s.anchor)?;
                    let memo_hash = s.binding(self.pool)?;
                    expected_stmt.extend(public_values(&root, &s.to_air_spend(), &memo_hash)?);
                    total_outflow = total_outflow
                        .checked_add(s.outflow()?)
                        .context("batch outflow overflow")?;
                    total_fees = total_fees
                        .checked_add(s.fee)
                        .context("batch fee overflow")?;
                }
                let new_bal = self
                    .balance
                    .checked_sub(total_outflow)
                    .context("unfunded batch fee or payout")?;

                AggregatedBundle::verify_portable(
                    verifier_bytes,
                    verifier_bytes,
                    proof,
                    &expected_stmt,
                )?;

                for s in spends {
                    self.spent.insert(s.nullifier);
                    for n in &s.notes {
                        self.tree.append(n.commitment)?;
                        self.notes.push(n.clone());
                    }
                }
                self.balance = new_bal;
                self.payouts.extend(spends.iter().filter_map(|s| s.payout));
                self.batch_fees = self
                    .batch_fees
                    .checked_add(total_fees)
                    .context("batch fee overflow")?;
                Ok(())
            }
        }
    }
}
