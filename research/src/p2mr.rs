//! Personal coins have one Hashstone leaf and a raw 48-byte SHRINCS key.
use anyhow::{Context, Result, ensure};
use bdk_wallet::shrincs::mux_sighash;
use bitcoin::{
    Script, ScriptBuf, TapLeafHash, TapSighashType, Transaction, TxOut, Witness,
    hashes::Hash as _,
    opcodes::all::OP_CHECKSIG,
    sighash::Prevouts,
    taproot::LeafVersion,
    transaction::{InputWeightPrediction, predict_weight},
};
use glyphteck_binding::Hash;
use shrincs_draft::{PublicKey, SecretKey, Structure, params, verify};
use zeroize::Zeroizing;

pub mod comparison;

const LEAF_VERSION: u8 = 0xc2;
pub(crate) const CONTEXT: &[u8] = b"bitcoin/tapscript";
pub(crate) const CONTROL: u8 = LEAF_VERSION | 1;
const KEY_VERSION: u8 = 3;
const SCRIPT_LEN: usize = 1 + params::PUBKEY_SIZE + 1;

/// Personal wallet spends are stateless. The one-leaf alternative is
/// available only to the isolated comparison, behind a durable decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Choice {
    Stateless,
    FirstLeaf,
}

impl Choice {
    fn counter(self) -> Option<u64> {
        match self {
            Self::Stateless => None,
            Self::FirstLeaf => Some(0),
        }
    }

    fn signature_bytes(self) -> usize {
        match self {
            Self::Stateless => params::SL_SIGNATURE_SIZE,
            Self::FirstLeaf => params::SF_SIGNATURE_SIZE_MIN,
        }
    }

    // Default hash type, 48-byte key with its push and opcode, no siblings.
    fn input(self) -> InputWeightPrediction {
        InputWeightPrediction::from_slice(0, &[self.signature_bytes(), SCRIPT_LEN, 1])
    }

    fn vbytes(self, tx: &Transaction) -> u64 {
        predict_weight(
            [self.input()],
            tx.output.iter().map(|out| out.script_pubkey.len()),
        )
        .to_vbytes_ceil()
    }
}

pub fn owner_size(tx: &Transaction) -> u64 {
    Choice::Stateless.vbytes(tx)
}

/// Marginal size of a deposit input in an already witnessed transaction.
pub fn added_size() -> u64 {
    40 + Choice::Stateless.input().weight().to_vbytes_ceil()
}

fn script(key: &PublicKey) -> ScriptBuf {
    ScriptBuf::from_bytes(
        [
            &[params::PUBKEY_SIZE as u8][..],
            key,
            &[OP_CHECKSIG.to_u8()],
        ]
        .concat(),
    )
}

pub(crate) fn leaf_hash(leaf: &Script) -> TapLeafHash {
    let version = LeafVersion::from_consensus(LEAF_VERSION).expect("valid Hashstone version");
    TapLeafHash::from_script(leaf, version)
}

/// Key version 3, default hash type, no annex or code separator. The caller
/// supplies the versioned hash of the script from the selected protocol.
pub(crate) fn message(tx: &Transaction, spent: &[TxOut], leaf: TapLeafHash) -> Result<Hash> {
    ensure!(!spent.is_empty() && spent.len() == tx.input.len());
    let hash = mux_sighash(
        tx,
        0,
        &Prevouts::All(spent),
        leaf,
        KEY_VERSION,
        TapSighashType::Default,
    )?;
    Ok(hash.to_byte_array())
}

pub struct Key {
    sk: Zeroizing<SecretKey>,
    leaf: ScriptBuf,
}

impl Key {
    pub fn from_seed(seed: &[u8; params::SEED_SIZE]) -> Result<Self> {
        // Derive the full reference key. Personal spends always use its stateless mode.
        let (sk, pk) = shrincs_draft::keygen(seed, Structure::unbalanced(16)?)?;
        Ok(Self {
            sk: Zeroizing::new(sk),
            leaf: script(&pk),
        })
    }

    pub fn root(&self) -> Hash {
        leaf_hash(&self.leaf).to_byte_array()
    }

    pub fn sign(self, tx: &mut Transaction, spent: &[TxOut]) -> Result<()> {
        self.authorize(tx, spent, Choice::Stateless)
    }

    fn authorize(self, tx: &mut Transaction, spent: &[TxOut], choice: Choice) -> Result<()> {
        let coin = spent.first().context("missing personal coin")?;
        ensure!(coin.script_pubkey.as_bytes() == glyphteck_payments::p2mr(self.root()));
        let digest = message(tx, spent, leaf_hash(&self.leaf))?;
        let sig = shrincs_draft::sign(&digest, CONTEXT, &self.sk, choice.counter(), None)?;
        tx.input[0].witness =
            Witness::from_slice(&[sig.as_slice(), self.leaf.as_bytes(), &[CONTROL]]);
        verify_choice(tx, spent, choice)
    }
}

/// Verify the signature on a bare 48-byte key and OP_CHECKSIG. The caller
/// checks the control path against the actual previous output.
pub(crate) fn verify_leaf(tx: &Transaction, spent: &[TxOut]) -> Result<TapLeafHash> {
    let first = tx.input.first().context("missing personal input")?;
    let w = &first.witness;
    ensure!(first.script_sig.is_empty() && w.len() == 3);
    let raw = &w[1];
    ensure!(
        raw.len() == SCRIPT_LEN
            && raw[0] == params::PUBKEY_SIZE as u8
            && raw[SCRIPT_LEN - 1] == OP_CHECKSIG.to_u8()
    );
    let pk: &PublicKey = raw[1..SCRIPT_LEN - 1].try_into()?;
    let hash = leaf_hash(Script::from_bytes(raw));
    let digest = message(tx, spent, hash)?;
    ensure!(
        verify(&digest, &w[0], CONTEXT, pk),
        "Hashstone signature rejected"
    );
    Ok(hash)
}

/// Only a stateless signature on the wallet's depth-zero descriptor can
/// authorize a personal spend in the local experiment.
pub fn verify_owner(tx: &Transaction, spent: &[TxOut]) -> Result<()> {
    verify_choice(tx, spent, Choice::Stateless)
}

fn verify_choice(tx: &Transaction, spent: &[TxOut], choice: Choice) -> Result<()> {
    let hash = verify_leaf(tx, spent)?;
    let w = &tx.input[0].witness;
    ensure!(
        w[2] == [CONTROL]
            && spent[0].script_pubkey.as_bytes() == glyphteck_payments::p2mr(hash.to_byte_array()),
        "different personal coin"
    );
    let signature = &w[0];
    ensure!(
        signature.len() == choice.signature_bytes(),
        "incorrect signature length"
    );
    match choice {
        Choice::Stateless => ensure!(
            signature[0] == params::FXMSS_HEIGHT,
            "expected stateless signature"
        ),
        Choice::FirstLeaf => ensure!(
            signature[0] == params::FXMSS_HEIGHT - 1 && signature[1 + params::N] == 1,
            "expected first leaf of the unbalanced tree"
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{Amount, OutPoint};

    #[test]
    fn restoring_the_wallet_recreates_the_complete_spend() -> Result<()> {
        let seed = [0x42; params::SEED_SIZE];
        let key = Key::from_seed(&seed)?;
        let spent = [TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: ScriptBuf::from_bytes(glyphteck_payments::p2mr(key.root())),
        }];
        let dest = Key::from_seed(&[0x81; params::SEED_SIZE])?;
        let output = TxOut {
            value: Amount::from_sat(40_000),
            script_pubkey: ScriptBuf::from_bytes(glyphteck_payments::p2mr(dest.root())),
        };
        let mut first = glyphteck_regtest::spending(OutPoint::null(), vec![output]);
        let mut restored = first.clone();
        key.sign(&mut first, &spent)?;
        Key::from_seed(&seed)?.sign(&mut restored, &spent)?;
        assert_eq!(first, restored);
        assert_eq!(first.vsize() as u64, owner_size(&first));
        Ok(())
    }
}
