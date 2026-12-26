//! Single-leaf P2MR authorizations. A recoverable key always signs statelessly.
//! The short signature is confined to a fresh, non-exportable, consuming fee key.
use anyhow::{Context, Result, ensure};
use bdk_shrincs::{SEED_SIZE, SecretKey, SignatureKind, signature_kind};
use bitcoin::{
    Amount, Script, ScriptBuf, Transaction, TxOut, Witness,
    hashes::Hash,
    sighash::{Prevouts, SighashCache},
};
use hashcover::{
    consts::{SHRINCS_CONTEXT, SHRINCS_STRUCTURE},
    p2mr::{P2mrControlBlock, P2mrScriptBuf},
    script::{LeafKind, leaf_kind, shrincs_leaf},
    sighash::shrincs_sighash,
};
use rand::{RngCore, rngs::OsRng};
use zeroize::Zeroizing;

pub fn output(leaf: &Script, sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: P2mrScriptBuf::new_p2mr(leaf.tapscript_leaf_hash().into()).as_scriptbuf(),
    }
}

pub fn control() -> Vec<u8> {
    P2mrControlBlock::new(Default::default()).serialize()
}

pub struct Key {
    secret: SecretKey,
    leaf: ScriptBuf,
}

impl Key {
    pub fn random() -> Result<Self> {
        let mut seed = Zeroizing::new([0; SEED_SIZE]);
        OsRng.fill_bytes(seed.as_mut());
        Self::from_seed(&seed)
    }

    pub fn from_seed(seed: &[u8; SEED_SIZE]) -> Result<Self> {
        let (secret, public) = bdk_shrincs::keygen(seed, SHRINCS_STRUCTURE)?;
        Ok(Self {
            secret,
            leaf: shrincs_leaf(&public),
        })
    }

    pub fn program(&self) -> [u8; 32] {
        self.leaf.tapscript_leaf_hash().to_byte_array()
    }

    pub fn output(&self, sats: u64) -> TxOut {
        output(&self.leaf, sats)
    }

    pub fn sign(&self, tx: &mut Transaction, prevout: &TxOut) -> Result<()> {
        self.authorize(tx, 0, std::slice::from_ref(prevout), None)
    }

    fn authorize(
        &self,
        tx: &mut Transaction,
        i: usize,
        prevouts: &[TxOut],
        counter: Option<u64>,
    ) -> Result<()> {
        ensure!(tx.input.len() == prevouts.len() && i < prevouts.len());
        ensure!(self.output(prevouts[i].value.to_sat()) == prevouts[i]);
        let hash = shrincs_sighash(
            &mut SighashCache::new(&*tx),
            i,
            &Prevouts::All(prevouts),
            self.leaf.tapscript_leaf_hash(),
        )?;
        let sig = bdk_shrincs::sign(
            hash.as_byte_array(),
            SHRINCS_CONTEXT,
            &self.secret,
            counter,
            None,
        )?;
        tx.input[i].witness =
            Witness::from_slice(&[sig.as_slice(), self.leaf.as_bytes(), &control()]);
        Ok(())
    }
}

pub struct OneUse(Key);

impl OneUse {
    pub fn new() -> Result<Self> {
        Ok(Self(Key::random()?))
    }

    pub fn output(&self, sats: u64) -> TxOut {
        self.0.output(sats)
    }

    pub fn sign(self, tx: &mut Transaction, index: usize, prevouts: &[TxOut]) -> Result<()> {
        // Never restore this key or sign a replacement. Re-broadcast the original bytes.
        self.0.authorize(tx, index, prevouts, Some(0))
    }
}

/// Check the public form of a SHRINCS authorization already validated by the node.
pub fn authorization(input: &bitcoin::TxIn, prevout: &TxOut, short: bool) -> Result<usize> {
    let stack = input.witness.to_vec();
    let [sig, leaf, control_block] = stack.as_slice() else {
        anyhow::bail!("bad signature witness")
    };
    ensure!(*control_block == control());
    let script = Script::from_bytes(leaf);
    ensure!(leaf_kind(script) == Some(LeafKind::Shrincs));
    ensure!(output(script, prevout.value.to_sat()) == *prevout);
    let expected = hashcover::consts::SHRINCS_STRUCTURE
        .leaf_position(0)
        .context("missing first stateful leaf")?;
    match signature_kind(sig) {
        Some(SignatureKind::Stateful {
            leaf_index,
            leaf_height,
        }) if short && (leaf_index, leaf_height) == expected => {}
        Some(SignatureKind::Stateless) if !short => {}
        _ => anyhow::bail!("wrong SHRINCS signature form"),
    }
    Ok(sig.len())
}
