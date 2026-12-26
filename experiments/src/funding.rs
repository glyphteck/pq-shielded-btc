//! The SDK's normal regtest receive and change branches fund each independent transaction.
use crate::regtest::Node;
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Address, Amount, Block, Network, OutPoint, ScriptBuf, Transaction, TxOut, Witness,
    consensus::serialize,
    hashes::Hash,
    secp256k1::{PublicKey, Secp256k1},
    sighash::{Prevouts, SighashCache, TapSighashType},
};
use glyphteck_bitcoin::{
    bitcoin_data::{self, Filters, Record},
    bitcoin_keys::DirectKeys,
};
use glyphteck_regtest::spending;
use rand::{RngCore, rngs::OsRng};
use sba_core::envelope::CANDIDATE_PREFIX;
use sba_indexer::{ChainSource, carrier::CarrierMode};
use zeroize::Zeroizing;

pub fn wallet() -> Result<DirectKeys> {
    let mut entropy = Zeroizing::new([0; 16]);
    OsRng.fill_bytes(entropy.as_mut());
    DirectKeys::from_entropy(
        entropy.as_slice(),
        "REGTEST",
        glyphteck_bitcoin::DEFAULT_APPLICATION,
    )
    .context("direct regtest wallet")
}

pub fn address(keys: &DirectKeys, branch: u32) -> Result<Address> {
    let key = keys.address_pk(branch, 0).context("taproot address key")?;
    let (internal, _) = PublicKey::from_slice(&key)?.x_only_public_key();
    Ok(Address::p2tr(
        &Secp256k1::verification_only(),
        internal,
        None,
        Network::Regtest,
    ))
}

pub struct Coin {
    keys: DirectKeys,
    point: OutPoint,
    prevout: TxOut,
}

impl Coin {
    pub fn mine(node: &Node) -> Result<Self> {
        let keys = wallet()?;
        let to = address(&keys, 0)?;
        let block = node.rpc.block(&node.mine(1, &to)?)?;
        let coinbase = block.coinbase().context("missing coinbase")?;
        Self::received(keys, coinbase)
    }

    pub fn received(keys: DirectKeys, tx: &Transaction) -> Result<Self> {
        let script = address(&keys, 0)?.script_pubkey();
        let (index, prevout) = tx
            .output
            .iter()
            .enumerate()
            .find(|(_, out)| out.script_pubkey == script)
            .context("transaction did not pay this wallet")?;
        let point = OutPoint::new(tx.compute_txid(), index.try_into()?);
        Ok(Self {
            keys,
            point,
            prevout: prevout.clone(),
        })
    }

    pub fn fund(self, outputs: Vec<TxOut>) -> Result<Transaction> {
        let change = address(&self.keys, 1)?.script_pubkey();
        self.spend(outputs, change)
    }

    pub fn spend(self, outputs: Vec<TxOut>, change_script: ScriptBuf) -> Result<Transaction> {
        let mut tx = spending(self.point, outputs);
        let paid = tx.output.iter().map(|out| out.value).sum::<Amount>();
        let change = tx.output.len();
        tx.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: change_script,
        });
        // Size the final key-path witness at one regtest sat per virtual byte.
        tx.input[0].witness.push([0; 64]);
        let fee = Amount::from_sat(tx.vsize() as u64);
        tx.output[change].value = self
            .prevout
            .value
            .checked_sub(paid + fee)
            .context("funding amount")?;
        let digest = SighashCache::new(&tx).taproot_key_spend_signature_hash(
            0,
            &Prevouts::All(&[self.prevout]),
            TapSighashType::Default,
        )?;
        let mut aux = Zeroizing::new([0; 32]);
        OsRng.fill_bytes(aux.as_mut());
        let signature = self
            .keys
            .sign(0, 0, None, digest.as_byte_array(), &aux)
            .context("bitcoin taproot signature")?;
        tx.input[0].witness = Witness::from_slice(&[signature]);
        Ok(tx)
    }
}

/// Require the L1 decoder and the upstream indexer to agree on what the mined block actually says.
pub fn carrier(block: &Block) -> Result<(&Transaction, Vec<u8>)> {
    let data = bitcoin_data::extract(
        &serialize(block),
        true,
        &Filters {
            ordinals: false,
            op_return: true,
            content_type: None,
        },
    )
    .map_err(anyhow::Error::msg)?;
    ensure!(data.id == block.block_hash().to_string());
    let mut candidates = data.entries.iter().filter_map(|entry| {
        let Record::OpReturn(record) = &entry.record else {
            return None;
        };
        let [chunk] = record.chunks.as_slice() else {
            return None;
        };
        (record.push_only && !record.malformed && chunk.starts_with(&CANDIDATE_PREFIX))
            .then_some((entry, chunk))
    });
    let (entry, bytes) = candidates.next().context("missing shielded transfer")?;
    ensure!(
        candidates.next().is_none(),
        "multiple transfers in demonstration block"
    );
    let tx = &block.txdata[entry
        .transaction_index
        .context("missing transaction index")?];
    ensure!(entry.txid == tx.compute_txid().to_string() && entry.index == 0);
    let candidate = CarrierMode::OpReturn
        .extract(tx, &CANDIDATE_PREFIX)
        .context("indexer missed transfer")??;
    ensure!(candidate.envelope == **bytes, "different envelope bytes");
    Ok((tx, candidate.envelope))
}
