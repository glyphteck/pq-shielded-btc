//! Independent accounting over the published artifact. Consensus replay belongs
//! to bitcoin core and the application statement checks belong to the reader.
use anyhow::{Context, Result};
use bitcoin::{
    Block, OutPoint, Script, Transaction, TxOut,
    consensus::deserialize,
    hashes::{HashEngine, sha256},
    opcodes::all::OP_RETURN,
    script::Instruction,
};
use pq_shielded_btc::{StockRound, ledger::Envelope, sha256_hash::NoteTree};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

fn fixture() -> Result<(StockRound, Vec<Block>)> {
    let round = StockRound::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/regtest.json"
    ))?;
    let blocks = round
        .blocks
        .iter()
        .map(|hex| -> Result<Block> { Ok(deserialize(&hex::decode(hex)?)?) })
        .collect::<Result<_>>()?;
    Ok((round, blocks))
}

fn spends(blocks: &[Block]) -> Vec<&Transaction> {
    blocks
        .iter()
        .flat_map(|b| b.txdata.iter().skip(1))
        .collect()
}

// Independent root calculation using rust-bitcoin's block compression.
// The tree uses a single 64-byte block per pair, with no final padding.
fn pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut engine = sha256::HashEngine::default();
    engine.input(left);
    engine.input(right);
    engine.midstate().to_byte_array()
}

fn compare_root(leaves: &[[u8; 32]]) -> Result<()> {
    let mut tree = NoteTree::new();
    assert!(tree.is_empty());
    for &leaf in leaves {
        tree.append(leaf)?;
    }
    let mut level = leaves.to_vec();
    let mut empty = [0u8; 32];
    for _ in 0..20 {
        if level.len() % 2 == 1 {
            level.push(empty);
        }
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[a, b]| pair(a, b))
            .collect();
        empty = pair(&empty, &empty);
    }
    assert_eq!(level, [tree.root()]);
    Ok(())
}

#[test]
fn the_public_data_reassembles_in_block_order() -> Result<()> {
    let (_, blocks) = fixture()?;
    let mut data = Vec::new();
    for tx in spends(&blocks) {
        for output in &tx.output {
            if !output.script_pubkey.is_op_return() {
                continue;
            }
            let mut script = output.script_pubkey.instructions_minimal();
            assert_eq!(script.next().transpose()?, Some(Instruction::Op(OP_RETURN)));
            let Some(Instruction::PushBytes(push)) = script.next().transpose()? else {
                anyhow::bail!("missing payment data")
            };
            assert!(script.next().is_none());
            data.push(push.as_bytes().strip_prefix(b"gsn1").context("prefix")?);
        }
    }

    assert_eq!(data.len(), 22);
    assert_eq!(blocks.len(), 138);
    assert_eq!(spends(&blocks).len(), 33);
    let mut leaves = Vec::new();
    for (i, deposit) in data[..5].iter().enumerate() {
        let Envelope::Deposit(body) = Envelope::decode(deposit)? else {
            anyhow::bail!("missing deposit")
        };
        assert_eq!(body.sats, 4_500_000);
        let mut header = [0u8; 32];
        header[..4].copy_from_slice(&2u32.to_be_bytes());
        header[4..8].copy_from_slice(&(body.sats as u32).to_be_bytes());
        let leaf = pair(&header, &body.hidden);
        assert_eq!(leaf, body.note()?.commitment);
        if i < 4 {
            leaves.push(leaf);
        }
    }
    compare_root(&leaves)?;
    let parts = &data[5..21];
    let mut bytes = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        assert_eq!(part.len(), 98034);
        assert_eq!(&part[..2], &[1, i as u8]);
        bytes.extend(&part[34..]);
    }
    assert_eq!(bytes.len(), 1_568_000);
    let digest = Sha256::new()
        .chain_update(b"glyphteck/pq-shielded-btc/v1/transcript")
        .chain_update((bytes.len() as u64).to_le_bytes())
        .chain_update(&bytes)
        .finalize();
    for part in parts {
        assert_eq!(&part[2..34], &digest[..]);
    }
    let mut markers = BTreeSet::new();
    let mut new_notes = BTreeSet::new();
    let mut rest = bytes.as_slice();
    let txs = spends(&blocks);
    let joint = txs[22];
    for i in 0..8 {
        let (size, tail) = rest.split_first_chunk::<4>().context("missing length")?;
        let (frame, tail) = tail
            .split_at_checked(u32::from_le_bytes(*size) as usize)
            .context("missing frame")?;
        rest = tail;
        let envelope = Envelope::decode(frame)?;
        assert_eq!(envelope.encode()?, frame);
        if i < 2 {
            let Envelope::AggBatch { spends, .. } = envelope else {
                anyhow::bail!("expected transfer layer")
            };
            assert_eq!(spends.len(), 4);
            for spend in spends {
                assert!(markers.insert(spend.nullifier));
                assert!(spend.second_nullifier.is_none());
                assert_eq!(spend.anchor, 4 + i as u32 * 8);
                assert!(spend.payout.is_none());
                assert_eq!(spend.fee, 0);
                assert_eq!(spend.notes.len(), 2);
                for note in spend.notes {
                    assert!(new_notes.insert(note.commitment));
                    assert_eq!(note.memo.wire_len(), 5_522);
                    leaves.push(note.commitment);
                }
            }
            compare_root(&leaves)?;
        } else {
            let Envelope::SingleSpend { spend, .. } = envelope else {
                anyhow::bail!("expected terminal withdrawal")
            };
            assert!(markers.insert(spend.nullifier));
            let second = spend.second_nullifier.context("second note")?;
            assert!(markers.insert(second));
            assert!(spend.nullifier < second);
            assert_eq!(spend.anchor, 20);
            assert!(spend.notes.is_empty());
            assert_eq!(spend.fee, 0);
            let payout = spend.payout.context("missing payout")?;
            assert_eq!(payout.sats, 3_000_000);
            let output = &joint.output[i - 2];
            assert_eq!(output.value.to_sat(), payout.sats);
            assert_eq!(&output.script_pubkey.as_bytes()[2..], payout.recipient);
        }
    }
    assert_eq!(markers.len(), 20);
    assert_eq!(new_notes.len(), 16);
    assert!(rest.iter().all(|&b| b == 0));
    let roster = txs[6..22]
        .as_chunks::<4>()
        .0
        .iter()
        .flat_map(|row| {
            let mut coin = bitcoin::consensus::serialize(&OutPoint::new(row[0].compute_txid(), 0));
            coin.extend(bitcoin::consensus::serialize(&row[0].output[0]));
            coin
        })
        .collect::<Vec<_>>();
    let bound = Sha256::new()
        .chain_update(b"glyphteck/pq-shielded-btc/v1/distribution")
        .chain_update(32u64.to_le_bytes())
        .chain_update(digest)
        .chain_update((roster.len() as u64).to_le_bytes())
        .chain_update(roster)
        .finalize();
    assert_eq!(data[21][0], 2);
    assert_eq!(&data[21][1..], &bound[..]);
    Ok(())
}

#[test]
fn each_depositor_funds_four_fragments_and_preserves_its_principal_until_settlement() -> Result<()>
{
    let (_, blocks) = fixture()?;
    let txs = spends(&blocks);
    let joint = txs[22];
    assert_eq!(joint.input.len(), 4);
    assert_eq!(joint.output.len(), 7);
    assert!(joint.output[6].script_pubkey.is_op_return());
    assert!(
        joint.output[..6]
            .iter()
            .all(|o| o.value.to_sat() == 3_000_000 && o.script_pubkey.is_p2wsh())
    );
    assert!(
        joint.output[..6]
            .windows(2)
            .all(|w| w[0].script_pubkey < w[1].script_pubkey)
    );
    let mut deposits = txs[..4]
        .iter()
        .map(|tx| OutPoint::new(tx.compute_txid(), 0))
        .collect::<Vec<_>>();
    deposits.sort_unstable();
    let mut reserves = 0;
    for (i, group) in txs[6..22].as_chunks::<4>().0.iter().enumerate() {
        assert_eq!(group[0].input[0].previous_output, deposits[i]);
        assert_eq!(group[0].output.len(), 3);
        let sats = group[0].output[0].value.to_sat();
        assert!(sats > 4_500_000);
        reserves += sats;
        assert_eq!(
            joint.input[i].previous_output,
            OutPoint::new(group[0].compute_txid(), 0)
        );
        for (index, tx) in group.iter().enumerate() {
            assert_eq!(tx.input.len(), 1);
            assert_eq!(tx.output.len(), if index == 0 { 3 } else { 2 });
            assert!(tx.output.last().unwrap().script_pubkey.is_op_return());
            if index > 0 {
                assert_eq!(
                    tx.input[0].previous_output,
                    OutPoint::new(group[index - 1].compute_txid(), u32::from(index == 1))
                );
            }
        }
        assert_eq!(group[3].output[0].value.to_sat(), 5000);
        assert_eq!(
            txs[29 + i].input[0].previous_output,
            OutPoint::new(group[3].compute_txid(), 0)
        );
    }
    assert!(reserves - 18_000_000 >= 2 * joint.vsize() as u64);
    Ok(())
}

#[test]
fn every_sat_comes_from_one_of_five_distinct_funding_coins() -> Result<()> {
    let (round, blocks) = fixture()?;
    let mut utxos = BTreeMap::<OutPoint, &TxOut>::new();
    let mut issued = BTreeSet::new();
    let mut miners = 0;
    for (height, block) in blocks.iter().enumerate() {
        for (n, tx) in block.txdata.iter().enumerate() {
            if n == 0 {
                assert!(tx.is_coinbase());
                if height >= 5 {
                    assert!(tx.output.iter().all(|out| out.script_pubkey.is_op_return()));
                    continue;
                }
                assert_eq!(tx.output[0].value.to_sat(), 5_000_000_000);
            } else {
                assert!(!tx.input.is_empty());
                let mut incoming = 0;
                let mode = if tx.input.len() == 1 { 1 } else { 0x81 };
                for spend in &tx.input {
                    let coin = utxos
                        .remove(&spend.previous_output)
                        .context("unknown source")?;
                    let script =
                        Script::from_bytes(spend.witness.last().context("missing script")?);
                    assert_eq!(coin.script_pubkey, script.to_p2wsh());
                    assert_eq!(script.len(), 2036);
                    assert_eq!(spend.witness.len(), 50);
                    assert_eq!(spend.witness[0].last(), Some(&mode));
                    assert!(
                        (4..49)
                            .step_by(5)
                            .all(|i| spend.witness[i].last() == Some(&mode)
                                && spend.witness[i + 2].last() == Some(&mode))
                    );
                    incoming += coin.value.to_sat();
                }
                assert!(tx.weight().to_wu() <= 400_000);
                let fee = incoming - tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
                let count = tx.input.len() as u64;
                let bound = 4 * tx.base_size() as u64 + 2 + 3929 * count;
                assert_eq!(fee, (2 * bound.div_ceil(4)).div_ceil(count) * count);
                assert!(fee >= 2 * tx.vsize() as u64);
                miners += fee;
            }
            for (vout, out) in tx.output.iter().enumerate() {
                if out.script_pubkey.is_op_return() {
                    assert_eq!(out.value.to_sat(), 0);
                    continue;
                }
                assert!(out.script_pubkey.is_p2wsh());
                assert!(issued.insert(&out.script_pubkey));
                utxos.insert(OutPoint::new(tx.compute_txid(), vout as u32), out);
            }
        }
    }
    let left = utxos.values().map(|out| out.value.to_sat()).sum::<u64>();
    assert_eq!(left + miners, 25_000_000_000);
    let mut evidence = BTreeSet::new();
    for script in round.unspent_scripts {
        assert!(evidence.insert(Script::from_bytes(&hex::decode(script)?).to_p2wsh()));
    }
    assert_eq!(
        evidence,
        utxos
            .values()
            .map(|out| out.script_pubkey.clone())
            .collect()
    );
    Ok(())
}

#[test]
fn cancellation_exits_and_publisher_collection_each_use_one_owner_input() -> Result<()> {
    let (_, blocks) = fixture()?;
    let txs = spends(&blocks);
    let cancel = txs[5];
    assert_eq!(cancel.input.len(), 1);
    assert_eq!(
        cancel.input[0].previous_output,
        OutPoint::new(txs[4].compute_txid(), 0)
    );
    assert_eq!(cancel.output.len(), 1);
    let sweeps = &txs[txs.len() - 10..];
    let mut sources = BTreeSet::new();
    let mut collected = 0;
    for (index, tx) in sweeps.iter().enumerate() {
        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.output.len(), 1);
        let source = tx.input[0].previous_output;
        assert!(sources.insert(source));
        let parent = txs
            .iter()
            .find(|p| p.compute_txid() == source.txid)
            .context("unknown parent")?;
        let amount = parent.output[source.vout as usize].value.to_sat();
        let sent = tx.output[0].value.to_sat();
        assert_eq!(amount - sent, 2154);
        if index < 6 {
            assert_eq!(source, OutPoint::new(txs[22].compute_txid(), index as u32));
            assert_eq!(amount, 3_000_000);
        } else {
            assert_eq!(amount, 5000);
            collected += sent;
        }
    }
    assert_eq!(collected, 11_384);
    Ok(())
}
