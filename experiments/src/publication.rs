//! The fee payer signs the exact upstream envelope. A one-leaf P2MR has no ECC spend path.
use crate::{funding::Coin, regtest::Node};
use anyhow::{Context, Result, ensure};
use bdk_shrincs::STATELESS_SIGNATURE_SIZE;
use bitcoin::{Amount, OutPoint, Script, Transaction, TxOut, Witness};
use glyphteck_regtest::spending;
use glyphteck_shrincs::{self as shrincs, Key, control};
use hashcover::script::{LeafKind, leaf_kind};
use sba_core::envelope::TransferEnvelope;
use sba_indexer::carrier::carrier_output;

pub const ATTEMPTS: usize = 3;

const FEE: u64 = 10_000;

pub struct Publisher {
    key: Key,
    pub parent: Transaction,
}

impl Publisher {
    pub fn new(coin: Coin, vault: &Script) -> Result<Self> {
        let key = Key::random()?;
        // Each attempt spends its own fee output. Bitcoin itself must permit the replay.
        let mut outputs = vec![key.output(FEE); ATTEMPTS + 1];
        // Cover the eventual withdrawal's mining fee outside the shielded supply.
        outputs.push(TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: vault.to_owned(),
        });
        let parent = coin.fund(outputs)?;
        Ok(Self { key, parent })
    }

    pub fn sign(&self, vout: u32, envelope: &[u8]) -> Result<Transaction> {
        let point = OutPoint::new(self.parent.compute_txid(), vout);
        let prevout = self
            .parent
            .output
            .get(vout as usize)
            .context("missing fee output")?;
        let mut tx = spending(point, vec![carrier_output(envelope)]);
        self.key.sign(&mut tx, prevout)?;
        Ok(tx)
    }
}

/// Check the exact spending policy in addition to the node's consensus checks.
pub fn check(tx: &Transaction, parent: &Transaction, vout: u32, envelope: &[u8]) -> Result<()> {
    ensure!(tx.input.len() == 1 && tx.output == [carrier_output(envelope)]);
    let input = &tx.input[0];
    ensure!(input.previous_output == OutPoint::new(parent.compute_txid(), vout));
    let witness = input.witness.to_vec();
    let [sig, script, path] = witness.as_slice() else {
        anyhow::bail!("unexpected witness")
    };
    let leaf = Script::from_bytes(script);
    ensure!(sig.len() == STATELESS_SIGNATURE_SIZE && *path == control());
    ensure!(leaf_kind(leaf) == Some(LeafKind::Shrincs));
    ensure!(parent.output.get(vout as usize) == Some(&shrincs::output(leaf, FEE)));
    Ok(())
}

/// Isolate the signature check from proof verification with the very same fee input.
pub fn check_binding(node: &Node, tx: &Transaction, envelope: &TransferEnvelope) -> Result<()> {
    node.require_spendable(tx)?;
    let mut changed = tx.clone();
    let mut stack = tx.input[0].witness.to_vec();
    stack[0][1] ^= 1;
    changed.input[0].witness = Witness::from_slice(&stack);
    node.require_bad_signature(&changed)?;

    let mut swapped = tx.clone();
    let mut altered = envelope.clone();
    altered.proof[0] ^= 1;
    swapped.output[0] = carrier_output(&altered.to_bytes());
    node.require_bad_signature(&swapped)
}
