//! A bitcoin transaction id excludes the witness. Include a second partial
//! merkle tree, at identical positions, authenticated by the BIP141 coinbase.
//! The checkpoint must come from an independent, validating bitcoin node.
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Block, Transaction, TxMerkleNode, Txid, WitnessMerkleNode,
    block::Header,
    consensus::{deserialize, encode::serialize_hex, serialize},
    hashes::Hash,
    merkle_tree::{PartialMerkleTree, calculate_root_inline},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The all-zero coinbase wtxid is an explicit leaf, independent of its
/// witness reserved value. Both trees use bitcoin's own pair hashing.
fn witness_id(tx: &Transaction) -> Txid {
    if tx.is_coinbase() {
        Txid::all_zeros()
    } else {
        Txid::from_byte_array(tx.compute_wtxid().to_byte_array())
    }
}

fn committed(tx: &Transaction) -> Option<&[u8]> {
    tx.output
        .iter()
        .rev()
        .map(|o| o.script_pubkey.as_bytes())
        .find(|s| s.len() >= 38 && s.starts_with(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]))
        .map(|s| &s[6..38])
}

fn partial(txs: &[Transaction], matches: &[bool], id: fn(&Transaction) -> Txid) -> String {
    let ids = txs.iter().map(id).collect::<Vec<_>>();
    serialize_hex(&PartialMerkleTree::from_txids(&ids, matches))
}

/// Reduce an already verified bitcoin partial tree to the selected positions.
/// Branches that no longer lead to a match become a single hash. This removes
/// even the match flags for other things the sender watches in the same block.
struct Prune<'a> {
    flags: std::slice::Iter<'a, bool>,
    nodes: std::slice::Iter<'a, TxMerkleNode>,
    count: u32,
    keep: &'a BTreeSet<u32>,
    bits: Vec<bool>,
    hashes: Vec<TxMerkleNode>,
}

impl Prune<'_> {
    fn visit(&mut self, start: u32, width: u32) -> Result<TxMerkleNode> {
        let bit = self.bits.len();
        let base = self.hashes.len();
        let end = (start + width).min(self.count);
        let keep = self.keep.range(start..end).next().is_some();
        let matched = *self.flags.next().context("missing tree flag")?;
        ensure!(!keep || matched, "missing inclusion path");
        self.bits.push(keep);
        if !matched || width == 1 {
            let hash = *self.nodes.next().context("missing inclusion hash")?;
            self.hashes.push(hash);
            return Ok(hash);
        }
        let half = width / 2;
        let left = self.visit(start, half)?;
        let right = if start + half < end {
            self.visit(start + half, half)?
        } else {
            left
        };
        let root = calculate_root_inline(&mut [left, right]).expect("two nodes");
        if !keep {
            self.bits.truncate(bit + 1);
            self.hashes.truncate(base);
            self.hashes.push(root);
        }
        Ok(root)
    }
}

fn prune(encoded: &str, keep: &BTreeSet<u32>) -> Result<String> {
    let tree: PartialMerkleTree = deserialize(&hex::decode(encoded)?)?;
    let count = tree.num_transactions();
    let width = count
        .checked_next_power_of_two()
        .context("oversized tree")?;
    ensure!(keep.last().is_some_and(|&i| i < count), "bad tree position");
    let mut work = Prune {
        flags: tree.bits().iter(),
        nodes: tree.hashes().iter(),
        count,
        keep,
        bits: vec![],
        hashes: vec![],
    };
    work.visit(0, width)?;
    ensure!(work.nodes.next().is_none(), "unused tree hashes");
    // Bitcoin's partial tree uses a compact byte vector of low-bit-first flags.
    let flags = work
        .bits
        .chunks(8)
        .map(|chunk| {
            chunk
                .iter()
                .enumerate()
                .fold(0u8, |byte, (i, &v)| byte | (u8::from(v) << i))
        })
        .collect::<Vec<_>>();
    Ok(hex::encode(serialize(&(count, work.hashes, flags))))
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct Included {
    /// Only the coinbase and matching transactions, in chain order.
    transactions: Vec<String>,
    txids: String,
    wtxids: Option<String>,
}

impl Included {
    /// The index verifies the original before selecting and callers verify
    /// the resulting receipt against the same independently obtained tip.
    pub(super) fn subset(&self, header: &Header, positions: &BTreeSet<u32>) -> Result<Self> {
        let matches = self.verify(header)?;
        let mut keep = positions.clone();
        ensure!(
            !keep.is_empty() && keep.insert(0),
            "expected non-coinbase positions"
        );
        let mut transactions = vec![self.transactions[0].clone()];
        for ((slot, _), raw) in matches.iter().zip(&self.transactions[1..]) {
            if keep.contains(slot) {
                transactions.push(raw.clone());
            }
        }
        ensure!(
            transactions.len() == keep.len(),
            "missing indexed transaction"
        );
        Ok(Self {
            transactions,
            txids: prune(&self.txids, &keep)?,
            wtxids: self
                .wtxids
                .as_deref()
                .map(|tree| prune(tree, &keep))
                .transpose()?,
        })
    }

    pub(super) fn select(
        block: &Block,
        filter: impl Fn(&Transaction) -> bool,
    ) -> Result<Option<Self>> {
        ensure!(
            block.check_merkle_root() && block.check_witness_commitment(),
            "inconsistent bitcoin block"
        );
        let mut selected = block
            .txdata
            .iter()
            .enumerate()
            .map(|(i, t)| i != 0 && filter(t))
            .collect::<Vec<_>>();
        if !selected.iter().any(|v| *v) {
            return Ok(None);
        }
        selected[0] = true;
        let transactions = block
            .txdata
            .iter()
            .zip(&selected)
            .filter(|(_, keep)| **keep)
            .map(|(t, _)| serialize_hex(t))
            .collect();
        let txids = partial(&block.txdata, &selected, Transaction::compute_txid);
        let wtxids =
            committed(&block.txdata[0]).map(|_| partial(&block.txdata, &selected, witness_id));
        Ok(Some(Self {
            transactions,
            txids,
            wtxids,
        }))
    }

    pub(super) fn verify(&self, header: &Header) -> Result<Vec<(u32, Transaction)>> {
        let max = bitcoin::Weight::MAX_BLOCK.to_wu() / bitcoin::Weight::MIN_TRANSACTION.to_wu();
        ensure!(
            (2..=max as usize).contains(&self.transactions.len()),
            "invalid selection size"
        );
        let txs = self
            .transactions
            .iter()
            .map(|raw| Ok(deserialize::<Transaction>(&hex::decode(raw)?)?))
            .collect::<Result<Vec<_>>>()?;
        let coinbase = &txs[0];
        ensure!(
            coinbase.is_coinbase() && txs.iter().skip(1).all(|tx| !tx.is_coinbase()),
            "invalid coinbase position"
        );
        let tree: PartialMerkleTree = deserialize(&hex::decode(&self.txids)?)?;
        let mut matched = Vec::new();
        let mut positions = Vec::new();
        ensure!(
            tree.extract_matches(&mut matched, &mut positions)? == header.merkle_root
                && positions.first() == Some(&0)
                && matched
                    .iter()
                    .copied()
                    .eq(txs.iter().map(Transaction::compute_txid)),
            "transaction inclusion mismatch"
        );
        if let Some(expected) = committed(coinbase) {
            let bytes = self.wtxids.as_ref().context("missing witness tree")?;
            let proof: PartialMerkleTree = deserialize(&hex::decode(bytes)?)?;
            let mut hashes = Vec::new();
            let mut slots = Vec::new();
            let root = proof.extract_matches(&mut hashes, &mut slots)?;
            ensure!(
                tree.num_transactions() == proof.num_transactions()
                    && slots == positions
                    && hashes.iter().copied().eq(txs.iter().map(witness_id)),
                "witness inclusion mismatch"
            );
            let reserved = &coinbase.input[0].witness;
            ensure!(
                reserved.len() == 1 && reserved[0].len() == 32,
                "invalid witness reserved value"
            );
            let root = WitnessMerkleNode::from_byte_array(root.to_byte_array());
            let digest = Block::compute_witness_commitment(&root, &reserved[0]);
            ensure!(
                digest.as_byte_array() == expected,
                "wrong coinbase witness commitment"
            );
        } else {
            ensure!(
                self.wtxids.is_none()
                    && txs
                        .iter()
                        .all(|tx| tx.input.iter().all(|input| input.witness.is_empty())),
                "uncommitted witness"
            );
        }
        Ok(positions.into_iter().zip(txs).skip(1).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StockRound;
    use bitcoin::Witness;

    #[test]
    fn a_shared_block_discloses_only_the_requested_matches() -> Result<()> {
        // Compare byte for byte with rust-bitcoin building the smaller
        // proof directly from all the leaves, including an odd final branch.
        for count in [2, 3, 4, 5, 7, 8, 9, 29, 255, 256, 257] {
            let ids = (0..count)
                .map(|i: u32| Txid::hash(&i.to_le_bytes()))
                .collect::<Vec<_>>();
            let mut selected = (0..count).map(|i| i % 3 != 2).collect::<Vec<_>>();
            selected[count as usize - 1] = true;
            let full = serialize_hex(&PartialMerkleTree::from_txids(&ids, &selected));
            for position in 1..count {
                let keep = BTreeSet::from([0, position]);
                if !selected[position as usize] {
                    assert!(prune(&full, &keep).is_err());
                    continue;
                }
                let wanted = (0..count).map(|i| keep.contains(&i)).collect::<Vec<_>>();
                let expected = PartialMerkleTree::from_txids(&ids, &wanted);
                assert_eq!(prune(&full, &keep)?, serialize_hex(&expected));
            }
        }
        Ok(())
    }

    #[test]
    fn witness_is_checked_even_when_the_txid_is_unchanged() -> Result<()> {
        let round = StockRound::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/regtest.json"
        ))?;
        let block = round
            .blocks
            .iter()
            .map(|s| deserialize::<Block>(&hex::decode(s).unwrap()).unwrap())
            .find(|b| b.txdata.len() > 1)
            .unwrap();
        let mut bundle = Included::select(&block, |_| true)?.unwrap();
        let single = bundle.subset(&block.header, &BTreeSet::from([1]))?;
        assert_eq!(single.verify(&block.header)?, bundle.verify(&block.header)?);
        assert_eq!(single.txids, bundle.txids);
        assert_eq!(single.wtxids, bundle.wtxids);
        assert!(bundle.subset(&block.header, &BTreeSet::from([2])).is_err());
        assert_eq!(
            bundle.verify(&block.header)?[0],
            (1, block.txdata[1].clone())
        );
        let mut missing = bundle.clone();
        missing.wtxids = None;
        assert!(missing.verify(&block.header).is_err());
        for index in [0, 1] {
            let mut changed = block.txdata[index].clone();
            let witness = &mut changed.input[0].witness;
            let mut fields = witness.to_vec();
            fields[0][0] ^= 1;
            *witness = Witness::from_slice(&fields);
            assert_eq!(changed.compute_txid(), block.txdata[index].compute_txid());
            let mut altered = bundle.clone();
            altered.transactions[index] = serialize_hex(&changed);
            assert!(altered.verify(&block.header).is_err());
        }
        bundle.transactions.reverse();
        assert!(bundle.verify(&block.header).is_err());
        Ok(())
    }
}
