//! Generic stateless witness-v3 verifier boundary + unmodified-Bitcoin carrier verifier.
//!
//! An `OP_3 <program>` output commits to `SHA256("btc/w3/v1" || verifier_id || state_root || sats)`.
//! The node checks no app-specific rules itself; it dispatches statelessly by `verifier_id`
//! (currently supporting both pure SHA-256 and compact Poseidon2-16 STARK profiles).
pub mod hash;
mod history;
pub mod memo;
pub mod profile;
pub mod sha256_hash;
pub mod sha256_spend;
pub mod spend;
pub mod stark;
mod tree;
mod wire;

use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Transaction, TxOut, Witness,
    absolute::LockTime,
    consensus::{deserialize, serialize},
    hashes::{Hash as _, HashEngine, sha256},
    opcodes::all::{OP_PUSHNUM_2, OP_PUSHNUM_3},
    transaction::Version,
};
use profile::Digest32;
use tree::Frontier;
use wire::take;

pub use history::{History, Proposal};
pub use memo::{COMPACT_MEMO_LEN, Memo, compact_view_tag, open_compact, seal_compact};
pub use profile::{
    InputNote, OutputNote, PathStep, Profile, Verifier, VerifierSchedule, VerifierWindow,
};
pub use stark::{PROVER_ENTROPY_BYTES, SecurityBits};
pub use wire::{Action, Deposit, MAX_OUTPUTS, Payout, Sealed, Spend};

pub const ASSET: u32 = 0;
pub type Hash = [u8; 32];
const MAX_WEIGHT: u64 = 400_000;

pub(crate) fn hash_bytes(tag: &[u8], parts: &[&[u8]]) -> Hash {
    let mut h = sha256::Hash::engine();
    h.input(b"glyphteck/hashcover/shielded/regtest/");
    h.input(tag);
    for part in parts {
        h.input(&(part.len() as u64).to_le_bytes());
        h.input(part);
    }
    sha256::Hash::from_engine(h).to_byte_array()
}

/// Generic witness-v3 commitment: `SHA256("btc/w3/v1" || verifier_id || state_root || sats)`.
pub fn witness_v3_program(verifier_id: &Hash, state_root: &Hash, sats: u64) -> Hash {
    let mut h = sha256::Hash::engine();
    h.input(b"btc/w3/v1");
    h.input(verifier_id);
    h.input(state_root);
    h.input(&sats.to_le_bytes());
    sha256::Hash::from_engine(h).to_byte_array()
}

fn output(sats: u64, version: bitcoin::Opcode, program: Hash) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::builder()
            .push_opcode(version)
            .push_slice(program)
            .into_script(),
    }
}

struct Head {
    verifier: Verifier,
    pool: Hash,
    count: u32,
    root: Digest32,
    spent: Hash,
    event: Hash,
}

impl Head {
    fn state_root(&self) -> Hash {
        hash_bytes(
            b"state",
            &[
                &self.pool,
                &self.count.to_le_bytes(),
                &self.root,
                &self.spent,
                &self.event,
            ],
        )
    }

    fn program(&self, sats: u64) -> Hash {
        witness_v3_program(&self.verifier.id(), &self.state_root(), sats)
    }

    fn coin(&self, sats: u64) -> TxOut {
        output(sats, OP_PUSHNUM_3, self.program(sats))
    }
}

struct Effect {
    next: Head,
    notes: Vec<Sealed>,
    nullifier: Option<Digest32>,
    outputs: Vec<TxOut>,
    balance: u64,
}

fn transition(program: Hash, sats: u64, witness: &Witness, inputs: usize) -> Result<Effect> {
    let mut w = witness.iter();
    let verifier_bytes = w.next().context("missing verifier id")?;
    let mut state = w.next().context("missing state")?;
    let body = w.next().context("missing statement")?;
    let proof = w.next().context("missing proof")?;
    ensure!(
        w.next().is_none() && (1..=2).contains(&inputs),
        "invalid spend shape"
    );
    let verifier_id: Hash = verifier_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("bad verifier id length"))?;
    let verifier = Verifier::from_id(&verifier_id).context("unknown verifier id")?;
    let profile = verifier.profile();

    let pool = take(&mut state)?;
    let count = u32::from_le_bytes(take(&mut state)?);
    let mut spent = take(&mut state)?;
    let event = take(&mut state)?;
    let action = Action::decode(profile, body)?;

    // Reconstruct both the private spend's anchor and today's root from one frontier.
    let anchor = match &action {
        Action::Deposit(_) => count,
        Action::Spend(s) => s.anchor,
    };
    ensure!(anchor > 0 && anchor <= count);
    let mut frontier = Frontier::new(profile);
    frontier.extend_to(anchor, &mut state)?;
    let root = frontier.root()?;
    frontier.extend_to(count, &mut state)?;
    let previous = Head {
        verifier,
        pool,
        count,
        root: frontier.root()?,
        spent,
        event,
    };
    ensure!(
        previous.program(sats) == program,
        "wrong previous pool state"
    );

    let (balance, notes, nullifier, payout) = match &action {
        Action::Deposit(d) => {
            ensure!(inputs == 2 && state.is_empty() && proof.is_empty());
            (
                sats.checked_add(d.sats).context("deposit overflow")?,
                vec![d.note(profile)?],
                None,
                None,
            )
        }
        Action::Spend(s) => {
            spent = tree::insert(spent, &s.nullifier, state)?;
            let memo_hash = action.binding(pool)?;
            let after_fee = sats.checked_sub(s.fee).context("unfunded fee")?;
            verifier.verify(&root, s, memo_hash, proof)?;
            let balance = if let Some(p) = s.payout {
                after_fee
                    .checked_sub(p.sats)
                    .context("unfunded withdrawal")?
            } else {
                after_fee
            };
            (balance, s.notes.clone(), Some(s.nullifier), s.payout)
        }
    };
    ensure!(balance <= Amount::MAX_MONEY.to_sat(), "money range");
    for note in &notes {
        frontier.append(note.commitment)?;
    }
    let next = Head {
        verifier,
        pool,
        count: frontier.count,
        root: frontier.root()?,
        spent,
        event: hash_bytes(b"publication", &[body, proof]),
    };
    let mut outputs = Vec::new();
    if balance > 0 {
        outputs.push(next.coin(balance));
    } else {
        ensure!(notes.is_empty() && payout.is_some(), "empty successor");
    }
    if let Some(p) = payout {
        outputs.push(output(p.sats, OP_PUSHNUM_2, p.recipient));
    }
    Ok(Effect {
        next,
        notes,
        nullifier,
        outputs,
        balance,
    })
}

fn validate(program: Hash, sats: u64, tx: &Transaction) -> Result<Effect> {
    ensure!(tx.version == Version::TWO && tx.lock_time == LockTime::ZERO);
    ensure!(tx.weight().to_wu() <= MAX_WEIGHT, "pool weight limit");
    let input = tx.input.first().context("missing pool input")?;
    ensure!(input.script_sig.is_empty());
    let effect = transition(program, sats, &input.witness, tx.input.len())?;
    ensure!(
        tx.output == effect.outputs,
        "unauthorized successor, amount, fee or destination"
    );
    Ok(effect)
}

/// Generic stateless witness-v3 verifier entry point linked into `glyphteck-pool-regtestd`.
/// Dispatches purely by the `verifier_id` committed inside `program`.
///
/// # Safety
/// The caller holds 32 readable program bytes and `len` serialized transaction bytes
/// for the entire call. No pointer is kept or written through.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn glyphteck_verify_pool(
    program: *const u8,
    sats: i64,
    transaction: *const u8,
    len: usize,
) -> bool {
    if program.is_null() || transaction.is_null() || sats <= 0 || len > MAX_WEIGHT as usize {
        return false;
    }
    std::panic::catch_unwind(|| {
        // SAFETY: lengths are guaranteed by the node's CheckPool call site.
        let p = unsafe { *program.cast::<Hash>() };
        let bytes = unsafe { std::slice::from_raw_parts(transaction, len) };
        deserialize::<Transaction>(bytes).is_ok_and(|tx| validate(p, sats as u64, &tx).is_ok())
    })
    .unwrap_or(false)
}
