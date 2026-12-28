//! Pending private transfers and withdrawal requests. The bitcoin reader checks
//! the funding and every final withdrawal against the confirmed transaction.
use crate::{
    agg::{AggregatedBundle, Root, Shape},
    memo::{Memo, NoteSize},
    sha256_hash::{ASSET, Digest, MAX_OUTPUTS, NoteTree, TREE_DEPTH, commitment_from_hidden},
    single::{SingleVerifier, verify_single},
    spend_air::{Hash, Sha256Spend, public_values},
    statement,
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{OutPoint, consensus::serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{HashMap, HashSet};

pub const MAX_ENVELOPE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BATCH_SPENDS: usize = statement::MAX_LEAVES;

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

/// A registered identity selects one decoder before native verification.
/// The dense wire format shares verifier bytes with compact.
pub fn agg_verifier_id(root: Root, shape: Shape, width: usize, verifier_bytes: &[u8]) -> Hash {
    let (inputs, outputs) = shape.dimensions();
    hash_domain(
        match root {
            Root::Balanced | Root::Compact => b"agg-verifier",
            Root::Dense => b"agg-verifier/dense",
        },
        &[
            &[inputs as u8, outputs as u8],
            &(width as u32).to_le_bytes(),
            verifier_bytes,
        ],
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

/// The credit's owner can create a fresh salt locally. A payment sender
/// cannot create a recipient's self-deposit, so transfers always carry
/// complete encrypted delivery data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DepositKind {
    Encrypted,
    Derived,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DepositMemo {
    Encrypted(Memo),
    Derived([u8; 32]),
}

impl DepositMemo {
    pub fn kind(&self) -> DepositKind {
        match self {
            Self::Encrypted(_) => DepositKind::Encrypted,
            Self::Derived(_) => DepositKind::Derived,
        }
    }
    pub fn wire_len(&self) -> usize {
        match self {
            Self::Encrypted(memo) => memo.wire_len(),
            Self::Derived(salt) => salt.len(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositBody {
    pub sats: u64,
    pub hidden: Digest,
    pub memo: DepositMemo,
}

/// The payment codec continues to require a sealed note for every output.
/// Only a verified credit can introduce a locally derived opening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedNote {
    pub commitment: Digest,
    pub(crate) origin: Origin,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Origin {
    Deposit(DepositBody),
    Payment(Memo),
    PaymentChange(crate::memo::change::Delivery),
}

impl RecordedNote {
    pub fn deposit_kind(&self) -> Option<DepositKind> {
        match &self.origin {
            Origin::Deposit(body) => Some(body.memo.kind()),
            Origin::Payment(_) | Origin::PaymentChange(_) => None,
        }
    }
}

impl DepositBody {
    fn check(&self) -> Result<()> {
        ensure!(self.sats > 0, "zero deposit");
        if let DepositMemo::Encrypted(memo) = &self.memo {
            ensure!(
                memo.wire_len() == NoteSize::Payment.bytes(),
                "invalid deposit memo"
            );
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut b = Vec::with_capacity(1 + 8 + 32 + self.memo.wire_len());
        b.push(match self.memo.kind() {
            DepositKind::Encrypted => 0,
            DepositKind::Derived => 3,
        });
        b.extend_from_slice(&self.sats.to_le_bytes());
        b.extend_from_slice(&self.hidden);
        match &self.memo {
            DepositMemo::Encrypted(memo) => memo.encode(&mut b),
            DepositMemo::Derived(salt) => b.extend(salt),
        }
        Ok(b)
    }

    fn decode(bytes: &mut &[u8], kind: DepositKind) -> Result<Self> {
        let sats = u64::from_le_bytes(take(bytes)?);
        ensure!(sats > 0, "zero deposit");
        let hidden = take(bytes)?;
        let memo = match kind {
            DepositKind::Encrypted => DepositMemo::Encrypted(Memo::read(bytes, NoteSize::Payment)?),
            DepositKind::Derived => DepositMemo::Derived(take(bytes)?),
        };
        Ok(Self { sats, hidden, memo })
    }

    pub fn note(&self) -> Result<RecordedNote> {
        self.check()?;
        Ok(RecordedNote {
            commitment: commitment_from_hidden(self.sats, ASSET, &self.hidden)?,
            origin: Origin::Deposit(self.clone()),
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
    pub fn shape(&self) -> Result<Shape> {
        Shape::from_counts(
            1 + usize::from(self.second_nullifier.is_some()),
            self.notes.len(),
        )
    }
    pub fn markers(&self) -> impl Iterator<Item = Digest> {
        std::iter::once(self.nullifier).chain(self.second_nullifier)
    }

    fn delivery_size(&self) -> Result<Option<NoteSize>> {
        let Some(first) = self.notes.first() else {
            return Ok(None);
        };
        let size = NoteSize::from_bytes(first.memo.wire_len())?;
        ensure!(
            self.notes.iter().all(|n| n.memo.wire_len() == size.bytes()),
            "different output sizes"
        );
        if size == NoteSize::PaymentChange {
            ensure!(
                self.payout.is_none()
                    && self.notes.len() == 2
                    && self.notes[0].commitment < self.notes[1].commitment,
                "payment and change require an ordered pair"
            );
        }
        Ok(Some(size))
    }

    /// Resolve the two slots at their spend boundary, before a wallet
    /// scans the history or a recipient accepts an individual claim.
    pub(crate) fn deliveries(&self) -> Result<Vec<RecordedNote>> {
        if self.delivery_size()? == Some(NoteSize::PaymentChange) {
            let boxes = crate::memo::change::join(&self.notes[0].memo, &self.notes[1].memo)?;
            return Ok(self
                .notes
                .iter()
                .zip(boxes)
                .map(|(n, delivery)| RecordedNote {
                    commitment: n.commitment,
                    origin: Origin::PaymentChange(delivery),
                })
                .collect());
        }
        Ok(self
            .notes
            .iter()
            .map(|n| RecordedNote {
                commitment: n.commitment,
                origin: Origin::Payment(n.memo.clone()),
            })
            .collect())
    }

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
        if let Some(size) = self.delivery_size()? {
            b.extend_from_slice(&u16::try_from(size.bytes())?.to_le_bytes());
        }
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
        let size = if n == 0 {
            NoteSize::Payment
        } else {
            NoteSize::from_bytes(u16::from_le_bytes(take(bytes)?) as usize)?
        };
        let mut notes = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let commitment = take(bytes)?;
            let memo = Memo::read(bytes, size)?;
            notes.push(SealedNote { commitment, memo });
        }
        let body = Self {
            anchor,
            nullifier,
            second_nullifier,
            fee,
            payout,
            notes,
        };
        body.delivery_size()?;
        Ok(body)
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
    /// Tags 0 and 3 credit a deposit after the carrier verifies backing.
    Deposit(DepositBody),
    /// Tag 1: single-spend proof (`Sha256V1` or `Sha256V2`).
    SingleSpend {
        verifier_id: Hash,
        spend: SpendBody,
        proof: Vec<u8>,
    },
    /// Tag 2. One recursive proof for an ordered list with a common input and output count.
    AggBatch {
        verifier_id: Hash,
        spends: Vec<SpendBody>,
        proof: Vec<u8>,
    },
}

impl Envelope {
    /// Only real spend bodies. A duplicated proof at an odd tree layer
    /// never creates a second debit or credit.
    pub fn spends(&self) -> &[SpendBody] {
        match self {
            Self::Deposit(_) => &[],
            Self::SingleSpend { spend, .. } => std::slice::from_ref(spend),
            Self::AggBatch { spends, .. } => spends,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            Self::Deposit(d) => out.extend_from_slice(&d.encode()?),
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
                statement::width(n)?;
                let shape = spends[0].shape()?;
                out.push(2);
                out.extend_from_slice(verifier_id);
                out.extend_from_slice(&u16::try_from(n)?.to_le_bytes());
                for s in spends {
                    ensure!(s.shape()? == shape, "mixed spend shapes");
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
            0 => Self::Deposit(DepositBody::decode(&mut bytes, DepositKind::Encrypted)?),
            3 => Self::Deposit(DepositBody::decode(&mut bytes, DepositKind::Derived)?),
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
                statement::width(count)?;
                let mut spends = Vec::with_capacity(count);
                for _ in 0..count {
                    let len = u32::from_le_bytes(take(&mut bytes)?) as usize;
                    ensure!(len <= bytes.len(), "truncated batch spend body");
                    let (mut slice, rest) = bytes.split_at(len);
                    bytes = rest;
                    let s = SpendBody::decode(&mut slice)?;
                    ensure!(slice.is_empty(), "trailing batch spend body bytes");
                    let shape = s.shape()?;
                    if let Some(first) = spends.first() {
                        ensure!(SpendBody::shape(first)? == shape, "mixed spend shapes");
                    }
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
        root: Root,
        shape: Shape,
        width: usize,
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
        root: Root,
        shape: Shape,
        width: usize,
        verifier_bytes: Vec<u8>,
        activate_height: u32,
        sunset_height: Option<u32>,
    ) -> Result<Hash> {
        ensure!(
            statement::width(width)? == width && !verifier_bytes.is_empty(),
            "invalid recursive verifier"
        );
        if let Some(s) = sunset_height {
            ensure!(activate_height < s, "invalid verifier window");
        }
        let id = agg_verifier_id(root, shape, width, &verifier_bytes);
        ensure!(
            !self.entries.contains_key(&id),
            "duplicate recursive verifier"
        );
        self.entries.insert(
            id,
            VerifierEntry {
                id,
                label: format!("sha256-{root:?}-{shape:?}-{width}/v2"),
                kind: RegisteredVerifier::AggTree {
                    root,
                    shape,
                    width,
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
#[derive(Clone)]
pub struct Ledger {
    pool: Hash,
    schedule: VerifierSchedule,
    balance: u64,
    payouts: Vec<Payout>,
    batch_fees: u64,
    tree: NoteTree,
    notes: Vec<RecordedNote>,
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

    pub fn notes(&self) -> &[RecordedNote] {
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

    fn room(&self, outputs: usize) -> Result<()> {
        ensure!(
            outputs <= (1usize << TREE_DEPTH) - self.tree.len() as usize,
            "tree full"
        );
        Ok(())
    }

    /// Validate and apply an envelope at the given bitcoin height.
    pub fn apply_at(&mut self, height: u32, env: &Envelope) -> Result<()> {
        if let Envelope::Deposit(d) = env {
            let note = d.note()?;
            let balance = self
                .balance
                .checked_add(d.sats)
                .context("deposit overflow")?;
            self.tree.append(note.commitment)?;
            self.notes.push(note);
            self.balance = balance;
            return Ok(());
        }
        self.apply_spends(height, std::slice::from_ref(env))
    }

    /// All proofs in a window bind the same pre-window ledger. Check the
    /// entire debit set, including markers shared across different input
    /// counts, before exposing any one group's outputs to a wallet.
    pub(crate) fn apply_spends(&mut self, height: u32, groups: &[Envelope]) -> Result<()> {
        self.apply_bound(height, self.pool, groups)
    }

    // Only the ordered payment reader may use a previously accepted
    // binding. Debits and verifier activation always use the current state.
    pub(crate) fn apply_bound(
        &mut self,
        height: u32,
        binding: Hash,
        groups: &[Envelope],
    ) -> Result<()> {
        ensure!(!groups.is_empty(), "missing spend proof");
        let mut debit = HashSet::new();
        let mut outputs = 0usize;
        let mut balance = self.balance;
        let mut fees = self.batch_fees;
        for env in groups {
            let spends = env.spends();
            statement::width(spends.len())?;
            for s in spends {
                ensure!(s.anchor > 0 && s.anchor <= self.tree.len(), "bad anchor");
                for marker in s.markers() {
                    ensure!(!self.spent.contains(&marker), "spent note");
                    ensure!(debit.insert(marker), "duplicate nullifier");
                }
                outputs = outputs
                    .checked_add(s.notes.len())
                    .context("output overflow")?;
                balance = balance
                    .checked_sub(s.outflow()?)
                    .context("unfunded fee or payout")?;
                if matches!(env, Envelope::AggBatch { .. }) {
                    fees = fees.checked_add(s.fee).context("batch fee overflow")?;
                }
            }
        }
        self.room(outputs)?;
        // A common anchor needs one tree reconstruction for the whole
        // window. Never carry cached roots between ledgers or branches.
        let mut roots = HashMap::new();
        for env in groups {
            self.verify_group(height, binding, env, &mut roots)?;
        }
        for s in groups.iter().flat_map(Envelope::spends) {
            for note in s.deliveries()? {
                self.tree.append(note.commitment)?;
                self.notes.push(note);
            }
            self.payouts.extend(s.payout);
        }
        self.spent.extend(debit);
        self.balance = balance;
        self.batch_fees = fees;
        Ok(())
    }

    fn verify_group(
        &self,
        height: u32,
        binding: Hash,
        env: &Envelope,
        roots: &mut HashMap<u32, Digest>,
    ) -> Result<()> {
        let mut root_at = |anchor: u32| -> Result<Digest> {
            use std::collections::hash_map::Entry;
            Ok(match roots.entry(anchor) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => *entry.insert(self.tree.root_at(anchor)?),
            })
        };
        match env {
            Envelope::Deposit(_) => bail!("expected a spend proof"),
            Envelope::SingleSpend {
                verifier_id,
                spend,
                proof,
            } => {
                let entry = self.schedule.resolve_active(verifier_id, height)?;
                let RegisteredVerifier::Single(v) = entry.kind else {
                    bail!("verifier {} is not a single-spend verifier", entry.label);
                };
                let root = root_at(spend.anchor)?;
                let memo_hash = spend.binding(binding)?;
                verify_single(v, &root, &spend.to_air_spend(), &memo_hash, proof)
            }
            Envelope::AggBatch {
                verifier_id,
                spends,
                proof,
            } => {
                let entry = self.schedule.resolve_active(verifier_id, height)?;
                let RegisteredVerifier::AggTree {
                    root,
                    shape,
                    width,
                    verifier_bytes,
                } = &entry.kind
                else {
                    bail!("verifier {} is not an aggregated verifier", entry.label);
                };
                ensure!(
                    statement::width(spends.len())? == *width,
                    "wrong proof depth"
                );
                let mut leaves = Vec::with_capacity(spends.len());
                for s in spends {
                    ensure!(s.shape()? == *shape, "unexpected recursive spend shape");
                    let root = root_at(s.anchor)?;
                    leaves.push(public_values(
                        &root,
                        &s.to_air_spend(),
                        &s.binding(binding)?,
                    )?);
                }
                let expected = statement::root(leaves)?;
                let portable = root.decode(proof)?;
                AggregatedBundle::verify_portable(
                    verifier_bytes,
                    verifier_bytes,
                    &portable,
                    &expected,
                )
            }
        }
    }
}
