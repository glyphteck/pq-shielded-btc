//! The disconnected vault reader checks the public history returned by the
//! shielded verifier. Neither a publication nor the pool backing proves ownership.
use crate::{
    bitcoin_data::{decode_hex, extract, Filters, Record},
    bitcoin_provider::genesis,
    bitcoin_wire::{displayed_hash, Result},
};
use bitcoin::{BlockHash, OutPoint};
use serde::Serialize;

pub struct Publication<'a> {
    pub height: u32,
    pub output: OutPoint,
    pub payload: &'a [u8],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct History {
    network: &'static str,
    genesis_hash: &'static str,
    first_block: String,
    blocks: usize,
    tip: String,
    spends: usize,
    publications: usize,
}

/// The caller must replay the same blocks with Bitcoin Core and the shielded
/// verifier first. Only that verifier interprets proof and settlement payloads.
pub fn reconcile<'a>(
    blocks: &[String],
    tip: BlockHash,
    spends: usize,
    publications: impl IntoIterator<Item = Publication<'a>>,
) -> Result<History> {
    let filters = Filters {
        ordinals: false,
        op_return: true,
        content_type: None,
    };
    let mut expected = publications.into_iter();
    let network = "REGTEST";
    let genesis_hash = genesis()[network].as_str();
    let mut previous = genesis_hash.to_owned();
    let mut first_block = String::new();
    let mut count = 0;
    let mut observed = 0;
    for (i, block) in blocks.iter().enumerate() {
        let bytes = decode_hex(block.as_bytes())?;
        let data = extract(&bytes, true, &filters)?;
        // extract checked the block header, transaction tree and coinbase.
        if displayed_hash(&bytes[4..36]) != previous {
            return Err("vault block does not extend the regtest history");
        }
        if i == 0 {
            first_block.clone_from(&data.id);
        }
        previous = data.id;
        observed += data.transactions - 1;
        for entry in data.entries {
            // The coinbase may carry a witness commitment or discarded rewards.
            if entry.transaction_index == Some(0) {
                continue;
            }
            let item = expected.next().ok_or("unrecognized vault publication")?;
            let Record::OpReturn(record) = entry.record else {
                return Err("expected vault data output");
            };
            if entry.transaction_index.is_none()
                || item.height as usize != i + 1
                || item.output.txid.to_string() != entry.txid
                || item.output.vout as usize != entry.index
                || !record.push_only
                || record.malformed
                || !matches!(record.chunks.as_slice(), [bytes] if bytes.as_slice() == item.payload)
            {
                return Err("vault publication mismatch");
            }
            count += 1;
        }
    }
    if count == 0 || expected.next().is_some() {
        return Err("missing vault publication");
    }
    if previous != tip.to_string() || observed != spends {
        return Err("vault history mismatch");
    }
    Ok(History {
        network,
        genesis_hash,
        first_block,
        blocks: blocks.len(),
        tip: previous,
        spends,
        publications: count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        absolute::LockTime, blockdata::constants::genesis_block, consensus::encode::serialize_hex,
        transaction::Version, Amount, Network, ScriptBuf, Transaction, TxIn, TxOut,
    };

    #[test]
    fn only_the_complete_regtest_history_and_exact_publications_match() -> Result<()> {
        let mut block = genesis_block(Network::Regtest);
        let genesis = block.block_hash();
        block.header.prev_blockhash = genesis;
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(block.txdata[0].compute_txid(), 0),
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return(b"receipt"),
            }],
        };
        let output = OutPoint::new(tx.compute_txid(), 0);
        block.txdata.push(tx);
        block.header.merkle_root = block.compute_merkle_root().ok_or("merkle root")?;
        let blocks = [serialize_hex(&block)];
        let tip = block.block_hash();
        let record = || Publication {
            height: 1,
            output,
            payload: b"receipt",
        };
        let history = reconcile(&blocks, tip, 1, [record()])?;
        assert_eq!(history.first_block, tip.to_string());
        assert_eq!(history.genesis_hash, genesis.to_string());
        assert_eq!(history.publications, 1);
        assert!(reconcile(&blocks, genesis, 1, [record()]).is_err());
        assert!(reconcile(&blocks, tip, 2, [record()]).is_err());
        assert!(reconcile(&blocks, tip, 1, []).is_err());
        assert!(reconcile(&blocks, tip, 1, [record(), record()]).is_err());
        let mut changed = record();
        changed.height = 2;
        assert!(reconcile(&blocks, tip, 1, [changed]).is_err());
        let mut changed = record();
        changed.output.vout = 1;
        assert!(reconcile(&blocks, tip, 1, [changed]).is_err());
        let mut changed = record();
        changed.payload = b"another";
        assert!(reconcile(&blocks, tip, 1, [changed]).is_err());
        block.header.prev_blockhash = genesis_block(Network::Bitcoin).block_hash();
        let wrong = [serialize_hex(&block)];
        assert!(reconcile(&wrong, block.block_hash(), 1, [record()]).is_err());
        Ok(())
    }
}
