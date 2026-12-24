//! The entire contract between a proof program and Bitcoin. No application state format.
#![no_std]
extern crate alloc;

use alloc::vec::Vec;
use borsh::{BorshDeserialize, BorshSerialize};
use risc0_zkp::core::hash::sha::{Impl, Sha256};

pub type Hash = [u8; 32];
pub const MAX_DATA_BYTES: usize = 16 * 1024;
pub const MAX_JOURNAL_BYTES: usize = 64 * 1024;
pub const MAX_SEAL_BYTES: usize = 384_000;

pub fn hash(domain: &[u8], body: &impl BorshSerialize) -> Hash {
    let mut bytes = Vec::from(domain);
    body.serialize(&mut bytes).expect("serialize hash input");
    Impl::hash_bytes(&bytes).as_bytes().try_into().unwrap()
}

pub fn is_proof(script: &[u8]) -> bool {
    script.len() == 34 && script.starts_with(&[0x53, 32])
}

/// A native witness version 3 program commits to the application and its initial state.
pub fn lock(image: Hash, state: Hash) -> Vec<u8> {
    let mut script = Vec::from([0x53, 32]);
    script.extend(hash(b"glyphteck/bitcoin/proof-lock/v1\0", &(image, state)));
    script
}

#[derive(Clone, PartialEq, Eq, Debug, BorshSerialize, BorshDeserialize)]
pub struct Coin {
    pub sats: u64,
    pub script: Vec<u8>,
}

#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct Input {
    pub txid: Hash,
    pub vout: u32,
    pub sequence: u32,
    pub script_sig: Vec<u8>,
    pub previous: Coin,
    /// Present exactly for native proof coins. Their scripts all select the same image.
    pub state: Option<Hash>,
}

/// One execution authorizes every proof coin. Ordinary inputs keep their own script rules.
/// Wire order, including internal txid bytes. Witnesses are excluded to avoid cycles.
#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct Context {
    pub image: Hash,
    pub version: i32,
    pub lock_time: u32,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Coin>,
    pub data: Vec<u8>,
}

impl Context {
    pub fn journal(&self) -> Vec<u8> {
        let mut bytes = Vec::from(&b"glyphteck/bitcoin/proof-transaction/v1\0"[..]);
        self.serialize(&mut bytes).expect("serialize spend");
        bytes
    }
}

#[cfg(not(target_os = "zkvm"))]
mod bitcoin_context {
    use super::*;
    use bitcoin::{Transaction, TxOut, hashes::Hash as _};

    impl From<&TxOut> for Coin {
        fn from(out: &TxOut) -> Self {
            Self {
                sats: out.value.to_sat(),
                script: out.script_pubkey.to_bytes(),
            }
        }
    }

    impl Context {
        /// Construct independently from the transaction and the node's spent coins.
        /// Assign one state per native proof input in wire order. Never let the prover
        /// choose which inputs must be covered.
        pub fn from_spend(
            tx: &Transaction,
            spent: &[TxOut],
            image: Hash,
            states: &[u8],
            data: &[u8],
        ) -> Option<Self> {
            let (states, remainder) = states.as_chunks::<32>();
            if spent.len() != tx.input.len()
                || data.len() > MAX_DATA_BYTES
                || states.is_empty()
                || !remainder.is_empty()
            {
                return None;
            }
            let mut states = states.iter();
            let mut inputs = Vec::with_capacity(spent.len());
            for (input, prev) in tx.input.iter().zip(spent) {
                let script = prev.script_pubkey.as_bytes();
                let state = if is_proof(script) {
                    let state = *states.next()?;
                    if script != lock(image, state) {
                        return None;
                    }
                    Some(state)
                } else {
                    None
                };
                inputs.push(Input {
                    txid: input.previous_output.txid.to_byte_array(),
                    vout: input.previous_output.vout,
                    sequence: input.sequence.0,
                    script_sig: input.script_sig.to_bytes(),
                    previous: Coin::from(prev),
                    state,
                });
            }
            if states.next().is_some() {
                return None;
            }
            let ctx = Self {
                image,
                version: tx.version.0,
                lock_time: tx.lock_time.to_consensus_u32(),
                inputs,
                outputs: tx.output.iter().map(Coin::from).collect(),
                data: data.to_vec(),
            };
            (ctx.journal().len() <= MAX_JOURNAL_BYTES).then_some(ctx)
        }
    }
}
