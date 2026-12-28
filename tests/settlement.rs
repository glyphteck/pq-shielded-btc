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

#[path = "rounds/recordings.rs"]
mod recordings;

fn fixture() -> Result<(StockRound, Vec<Block>)> {
    recorded("regtest")
}

fn recorded(name: &str) -> Result<(StockRound, Vec<Block>)> {
    let round = StockRound::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(format!("{name}.json")),
    )?;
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

/// Classify by outpoints rather than block positions. In particular a
/// service output is income and its later collection is a separate spend.
fn compare_charges(plan: &str, blocks: &[Block]) -> Result<()> {
    use pq_shielded_btc::{Price, alternatives, quote, witness::Publisher};
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/rounds")
        .join(plan);
    let choices = alternatives(&dir)?;
    let mut selected = choices.iter().filter(|c| c.selected);
    let policy = selected.next().context("missing selected price")?;
    assert!(selected.next().is_none());
    let Price::Available(expected) = &policy.result else {
        anyhow::bail!("selected price unavailable")
    };
    let (joint, sweeps) = recordings::collections(blocks)?;
    for (payment, sweep) in joint.output.iter().zip(sweeps) {
        let [received] = sweep.output.as_slice() else {
            anyhow::bail!("expected a single collection output")
        };
        assert!(received.value < payment.value);
    }
    let parents = joint
        .input
        .iter()
        .map(|i| i.previous_output.txid)
        .collect::<BTreeSet<_>>();
    assert_eq!(parents.len(), joint.input.len());
    let mut live = BTreeMap::<OutPoint, (&TxOut, bool)>::new();
    let mut deposits = 0;
    let mut publication = 0;
    let mut settlement = 0;
    let mut collection = 0;
    let mut gross = 0;
    let mut net = 0;
    for tx in blocks.iter().flat_map(|b| &b.txdata) {
        let id = tx.compute_txid();
        if !tx.is_coinbase() {
            let mut incoming = 0;
            let mut funded = false;
            let mut service = false;
            let mut reveal = false;
            for i in &tx.input {
                let point = i.previous_output;
                let (source, subsidy) = live.remove(&point).context("unknown fee input")?;
                incoming += source.value.to_sat();
                funded |= subsidy;
                if parents.contains(&point.txid) && point.vout != 0 {
                    if policy.publisher == Publisher::Service && point.vout == 1 {
                        service = true;
                    } else {
                        reveal = true;
                    }
                }
            }
            let paid = tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
            let fee = incoming.checked_sub(paid).context("unfunded transaction")?;
            assert!(fee >= expected.rate_sats_per_vbyte * tx.vsize() as u64);
            if funded {
                deposits += fee;
            } else if id == joint.compute_txid() {
                settlement += fee;
            } else if parents.contains(&id) || reveal {
                publication += fee;
                if parents.contains(&id) && policy.publisher == Publisher::Service {
                    gross += tx.output[1].value.to_sat();
                }
            } else {
                collection += fee;
                if service {
                    net += paid;
                }
            }
        }
        for (i, out) in tx.output.iter().enumerate() {
            if !out.script_pubkey.is_op_return() {
                assert!(
                    live.insert(OutPoint::new(id, i as u32), (out, tx.is_coinbase()))
                        .is_none()
                );
            }
        }
    }
    let miner = deposits + publication + settlement + collection;
    assert_eq!(deposits, expected.deposit_miner_sats);
    assert_eq!(publication, expected.publication_miner_sats);
    assert_eq!(settlement, expected.joint_miner_sats);
    assert_eq!(collection, expected.refund_and_collection_miner_sats);
    assert_eq!(gross, expected.publisher_sats);
    assert_eq!(net, expected.publisher_net_sats);
    assert_eq!(miner, expected.total_miner_sats);
    assert_eq!(miner + net, expected.participant_cost_sats);
    assert_eq!(miner + net, quote(&dir)?.participant_cost_sats);
    Ok(())
}

#[test]
fn quoted_costs_match_the_recorded_spend_graph() -> Result<()> {
    for &(name, plan, _) in recordings::RECORDINGS {
        compare_charges(plan, &recorded(name)?.1)
            .with_context(|| format!("accounting for {name}"))?;
    }
    Ok(())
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
    let txs = spends(&blocks);
    assert_eq!(txs.len(), 22);
    assert_eq!(blocks.len(), 126);
    let mut data = Vec::new();
    for tx in &txs {
        for output in &tx.output {
            if !output.script_pubkey.is_op_return() {
                continue;
            }
            let mut script = output.script_pubkey.instructions_minimal();
            assert_eq!(script.next().transpose()?, Some(Instruction::Op(OP_RETURN)));
            let Some(Instruction::PushBytes(push)) = script.next().transpose()? else {
                anyhow::bail!("missing marker")
            };
            assert!(script.next().is_none());
            data.push(push.as_bytes());
        }
    }
    assert_eq!(data.len(), 11);
    let mut leaves = Vec::new();
    for (i, raw) in data[..4].iter().enumerate() {
        let Envelope::Deposit(body) = Envelope::decode(raw.strip_prefix(b"gsn2").context("tag")?)?
        else {
            anyhow::bail!("missing deposit")
        };
        assert_eq!(body.sats, if i == 3 { 314159 } else { 1_000_000 });
        assert_eq!(body.memo.wire_len(), 1168);
        let mut header = [0; 32];
        header[..4].copy_from_slice(&2u32.to_be_bytes());
        header[4..8].copy_from_slice(&(body.sats as u32).to_be_bytes());
        let leaf = pair(&header, &body.hidden);
        assert_eq!(leaf, body.note()?.commitment);
        if i < 3 {
            leaves.push(leaf);
        }
    }
    compare_root(&leaves)?;
    let mut bytes = Vec::new();
    let parents = &txs[5..8];
    for (i, tx) in txs[8..14].iter().enumerate() {
        let marker = data[4 + i];
        assert_eq!(&marker[..4], b"gsw1");
        assert_eq!(marker[4], i as u8);
        assert_eq!(tx.input.len(), 28);
        for (n, input) in tx.input.iter().enumerate() {
            let parent = parents[i / 2];
            assert_eq!(
                input.previous_output,
                OutPoint::new(parent.compute_txid(), (2 + (i % 2) * 28 + n) as u32)
            );
            let script = Script::from_bytes(&input.witness[0]);
            let mut pushes = script.instructions_minimal().skip(2);
            let Some(Instruction::PushBytes(header)) = pushes.next().transpose()? else {
                anyhow::bail!("missing header")
            };
            let header = header.as_bytes();
            assert_eq!(&header[..4], b"gsw1");
            assert_eq!(&header[4..6], &[i as u8, n as u8]);
            assert_eq!(&header[6..], &marker[5..]);
            for _ in 0..7 {
                let Some(Instruction::PushBytes(value)) = pushes.next().transpose()? else {
                    anyhow::bail!("missing push")
                };
                assert_eq!(value.len(), 500);
                bytes.extend_from_slice(value.as_bytes());
            }
        }
    }
    assert_eq!(bytes.len(), 588_000);
    let digest = Sha256::new()
        .chain_update(b"glyphteck/pq-shielded-btc/v2/transcript")
        .chain_update((bytes.len() as u64).to_le_bytes())
        .chain_update(&bytes)
        .finalize();
    for marker in &data[4..10] {
        assert_eq!(&marker[5..], &digest[..]);
    }
    let joint = txs[14];
    let mut markers = BTreeSet::new();
    let mut new_notes = BTreeSet::new();
    let mut rest = bytes.as_slice();
    for (i, width) in [3, 2, 4].into_iter().enumerate() {
        let (size, tail) = rest.split_first_chunk::<4>().context("missing length")?;
        let (frame, tail) = tail
            .split_at_checked(u32::from_le_bytes(*size) as usize)
            .context("missing frame")?;
        rest = tail;
        let env = Envelope::decode(frame)?;
        assert_eq!(env.encode()?, frame);
        let Envelope::AggBatch { spends, .. } = env else {
            anyhow::bail!("expected a recursive proof")
        };
        assert_eq!(spends.len(), width);
        for (j, spend) in spends.iter().enumerate() {
            assert!(markers.insert(spend.nullifier));
            assert_eq!(spend.anchor, [3, 9, 13][i]);
            assert_eq!(spend.fee, 0);
            if i < 2 {
                assert!(spend.second_nullifier.is_none() && spend.payout.is_none());
                assert_eq!(spend.notes.len(), 2);
                for note in &spend.notes {
                    assert!(new_notes.insert(note.commitment));
                    assert_eq!(note.memo.wire_len(), 1_168);
                    leaves.push(note.commitment);
                }
            } else {
                let second = spend.second_nullifier.context("missing second note")?;
                assert!(spend.nullifier < second && markers.insert(second));
                assert!(spend.notes.is_empty());
                let payout = spend.payout.context("missing payout")?;
                assert_eq!(payout.sats, 750_000);
                assert_eq!(joint.output[j].value.to_sat(), payout.sats);
                assert_eq!(
                    &joint.output[j].script_pubkey.as_bytes()[2..],
                    payout.recipient
                );
            }
        }
        compare_root(&leaves)?;
    }
    assert_eq!(markers.len(), 13);
    assert_eq!(new_notes.len(), 10);
    assert!(rest.iter().all(|b| *b == 0));
    let roster = parents
        .iter()
        .flat_map(|parent| {
            let mut coin = bitcoin::consensus::serialize(&OutPoint::new(parent.compute_txid(), 0));
            coin.extend(bitcoin::consensus::serialize(&parent.output[0]));
            coin
        })
        .collect::<Vec<_>>();
    let bound = Sha256::new()
        .chain_update(b"glyphteck/pq-shielded-btc/v2/distribution")
        .chain_update(32u64.to_le_bytes())
        .chain_update(digest)
        .chain_update((roster.len() as u64).to_le_bytes())
        .chain_update(roster)
        .finalize();
    assert_eq!(&data[10][..5], b"gsn2\x02");
    assert_eq!(&data[10][5..], &bound[..]);
    Ok(())
}

#[test]
fn each_funder_retains_its_own_reserve_until_the_joint_spend() -> Result<()> {
    let (_, blocks) = fixture()?;
    let txs = spends(&blocks);
    let joint = txs[14];
    assert_eq!(joint.input.len(), 3);
    assert_eq!(joint.output.len(), 5);
    assert!(
        joint.output[..4]
            .iter()
            .all(|o| o.value.to_sat() == 750_000 && o.script_pubkey.is_p2wsh())
    );
    assert!(
        joint.output[..4]
            .windows(2)
            .all(|p| p[0].script_pubkey < p[1].script_pubkey)
    );
    let mut deposits = txs[..3]
        .iter()
        .map(|t| OutPoint::new(t.compute_txid(), 0))
        .collect::<Vec<_>>();
    deposits.sort_unstable();
    let mut reserves = 0;
    for (i, parent) in txs[5..8].iter().enumerate() {
        assert_eq!(parent.input.len(), 1);
        assert_eq!(parent.input[0].previous_output, deposits[i]);
        assert_eq!(parent.output.len(), 58);
        let sats = parent.output[0].value.to_sat();
        assert!(sats > 1_000_000);
        reserves += sats;
        assert_eq!(
            joint.input[i].previous_output,
            OutPoint::new(parent.compute_txid(), 0)
        );
        assert_eq!(parent.output[1].value.to_sat(), 5_000);
        let service = OutPoint::new(parent.compute_txid(), 1);
        assert_eq!(
            txs[15..]
                .iter()
                .flat_map(|tx| &tx.input)
                .filter(|i| i.previous_output == service)
                .count(),
            1
        );
        assert!(parent.output[2..].iter().all(|o| o.value.to_sat() < 2000));
    }
    assert!(reserves - 3_000_000 >= 2 * joint.vsize() as u64);
    Ok(())
}

#[test]
fn every_sat_comes_from_one_of_four_distinct_funding_coins() -> Result<()> {
    let (round, blocks) = fixture()?;
    let mut utxos = BTreeMap::<OutPoint, &TxOut>::new();
    let mut issued = BTreeSet::new();
    let mut miners = 0;
    for (height, block) in blocks.iter().enumerate() {
        for (n, tx) in block.txdata.iter().enumerate() {
            if n == 0 {
                assert!(tx.is_coinbase());
                if height >= 4 {
                    assert!(tx.output.iter().all(|out| out.script_pubkey.is_op_return()));
                    continue;
                }
                assert_eq!(tx.output[0].value.to_sat(), 5_000_000_000);
            } else {
                assert!(!tx.input.is_empty());
                let mut incoming = 0;
                let reveal = tx.input.len() == 28;
                let mode = if tx.input.len() == 1 { 1 } else { 0x81 };
                for spend in &tx.input {
                    let coin = utxos
                        .remove(&spend.previous_output)
                        .context("unknown source")?;
                    let script =
                        Script::from_bytes(spend.witness.last().context("missing script")?);
                    assert_eq!(coin.script_pubkey, script.to_p2wsh());
                    if reveal {
                        assert_eq!(script.len(), 3564);
                        assert_eq!(spend.witness.len(), 1);
                        incoming += coin.value.to_sat();
                        continue;
                    }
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
                if reveal {
                    assert_eq!(fee, 2 * tx.vsize() as u64)
                } else {
                    assert_eq!(fee, (2 * bound.div_ceil(4)).div_ceil(count) * count);
                }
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
    assert_eq!(left + miners, 20_000_000_000);
    assert_eq!(miners, 377_983);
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
    let cancel = txs[4];
    assert_eq!(cancel.input.len(), 1);
    assert_eq!(
        cancel.input[0].previous_output,
        OutPoint::new(txs[3].compute_txid(), 0)
    );
    assert_eq!(cancel.output.len(), 1);
    let sweeps = &txs[15..];
    assert_eq!(sweeps.len(), 7);
    let mut collected = 0;
    let joint = txs[14].compute_txid();
    let mut expected = (0..4)
        .map(|i| OutPoint::new(joint, i))
        .collect::<BTreeSet<_>>();
    let mut service = txs[5..8]
        .iter()
        .map(|p| OutPoint::new(p.compute_txid(), 1))
        .collect::<BTreeSet<_>>();
    for tx in sweeps {
        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.output.len(), 1);
        let source = tx.input[0].previous_output;
        let parent = txs
            .iter()
            .find(|p| p.compute_txid() == source.txid)
            .context("unknown parent")?;
        let amount = parent.output[source.vout as usize].value.to_sat();
        let sent = tx.output[0].value.to_sat();
        assert_eq!(amount - sent, 2154);
        if source.txid == joint {
            assert!(expected.remove(&source));
            assert_eq!(amount, 750_000);
        } else {
            assert!(service.remove(&source));
            assert_eq!(amount, 5000);
            collected += sent;
        }
    }
    assert!(expected.is_empty() && service.is_empty());
    assert_eq!(collected, 8_538);
    Ok(())
}
