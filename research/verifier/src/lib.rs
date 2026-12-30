//! The node accepts one RISC Zero recursive STARK for the exact transaction.
//! It independently reconstructs the successful, unconditional guest claim.
use bitcoin::{
    Transaction, TxOut, Witness,
    consensus::{deserialize, deserialize_partial},
};
use glyphteck_binding::{Context, Hash, MAX_JOURNAL_BYTES, MAX_SEAL_BYTES};
use risc0_circuit_recursion::control_id::POSEIDON2_CONTROL_IDS;
use risc0_zkvm::{
    MaybePruned, ReceiptClaim, SuccinctReceipt, Unknown,
    sha::{Digest, Digestible},
};
use std::{panic::catch_unwind, slice};

const HASH: &str = "poseidon2";
const DEPTH: usize = 8;

fn control(name: &str) -> Option<Digest> {
    POSEIDON2_CONTROL_IDS
        .iter()
        .find_map(|(label, id)| (*label == name).then_some(*id))
}

/// The pinned SDK's canonical Borsh layout for a pruned receipt. Bound all
/// three variable fields before decoding. There is no serialized guest claim,
/// segment list or caller-selected hash suite in this profile.
fn receipt(bytes: &[u8]) -> Option<SuccinctReceipt<Unknown>> {
    if bytes.len() > MAX_SEAL_BYTES {
        return None;
    }
    let (size, data) = bytes.split_first_chunk::<4>()?;
    let words = u32::from_le_bytes(*size) as usize;
    let extra = data.get(words.checked_mul(4)?..)?;
    let hash_start = 32 + 1 + 32;
    let index = hash_start + 4 + HASH.len() + 32;
    if extra.len() != index + 8 + DEPTH * 32
        || extra[32] != 1
        || extra[hash_start..hash_start + 4] != (HASH.len() as u32).to_le_bytes()
        || extra[index + 4..index + 8] != (DEPTH as u32).to_le_bytes()
    {
        return None;
    }
    let proof: SuccinctReceipt<Unknown> = borsh::from_slice(bytes).ok()?;
    // A joined execution or a completed receipt composition. Both must
    // prove the exact unconditional claim below. Never accept a lift,
    // an unresolved assumption or a prover-supplied control root.
    if proof.hashfn != HASH
        || (proof.control_id != control("join.zkr")? && proof.control_id != control("resolve.zkr")?)
    {
        return None;
    }
    Some(proof)
}

/// Verify an authorization before providing it to a composing guest.
pub fn recursive(image: Hash, journal: &[u8], bytes: &[u8]) -> Option<SuccinctReceipt<Unknown>> {
    let proof = receipt(bytes)?;
    let claim = ReceiptClaim::ok(Digest::from_bytes(image), journal.to_vec());
    // The SDK's Unknown claim is uninhabited. Only a pruned digest is representable.
    let MaybePruned::Pruned(id) = proof.claim;
    if id != claim.digest() {
        return None;
    }
    proof.verify_integrity().ok()?;
    Some(proof)
}

/// Use the same two recursive control IDs in the local wallet and node.
/// No lift may disclose the individual segment size.
pub fn seal(proof: SuccinctReceipt<ReceiptClaim>, image: Hash, journal: &[u8]) -> Option<Vec<u8>> {
    let bytes = borsh::to_vec(&proof.into_unknown()).ok()?;
    recursive(image, journal, &bytes)?;
    Some(bytes)
}

fn check(bytes: &[u8]) -> Option<()> {
    let (tx, n) = deserialize_partial::<Transaction>(bytes).ok()?;
    let (spent, m) = deserialize_partial::<Vec<TxOut>>(&bytes[n..]).ok()?;
    let witness: Witness = deserialize(&bytes[n + m..]).ok()?;
    if witness.len() != 4 {
        return None;
    }
    let image = witness[0].try_into().ok()?;
    let ctx = Context::from_spend(&tx, &spent, image, &witness[1], &witness[2])?;
    recursive(image, &ctx.journal(), &witness[3]).map(|_| ())
}

/// # Safety
/// Core owns the contiguous frame for the duration of this call. It serializes the transaction
/// without witnesses, all input coins in order and the first proof witness, using Bitcoin encoding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn glyphteck_verify_proof(frame: *const u8, size: usize) -> bool {
    if frame.is_null() || size > MAX_SEAL_BYTES + MAX_JOURNAL_BYTES + 1024 {
        return false;
    }
    catch_unwind(|| check(unsafe { slice::from_raw_parts(frame, size) }).is_some()).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recursive_controls_are_in_the_pinned_sdk() {
        for name in ["join.zkr", "resolve.zkr"] {
            assert!(risc0_zkvm::ALLOWED_CONTROL_IDS.contains(&control(name).unwrap()));
        }
        assert_ne!(control("join.zkr"), control("resolve.zkr"));
    }
}
