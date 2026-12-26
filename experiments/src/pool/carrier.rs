//! Publish the canonical PQ shielded core engine over UNMODIFIED Bitcoin using
//! standard BIP 341/342 Taproot witness envelopes (4x SegWit witness discount).
//!
//! Zero soft fork or consensus patch is required to publish, order, hot-swap
//! verifiers across a shared pure-SHA-256 state tree, or independently verify
//! transfers from genesis.
use super::wallet::{Backup, Delivery};
use super::{CASH_FEE, DEPOSIT, EXIT_FEE, PAYMENT, PUBLISHED, WITHDRAW, archive, import};
use crate::{
    funding::{self, Coin},
    regtest::Node,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Address, Amount, Block, OutPoint, Script, ScriptBuf, TapLeafHash, Transaction, TxOut, Witness,
    blockdata::constants::COINBASE_MATURITY,
    consensus::{deserialize, serialize},
    hashes::Hash,
    opcodes::{
        OP_FALSE,
        all::{OP_CHECKSIG, OP_ENDIF, OP_IF},
    },
    script::{Instruction, PushBytesBuf},
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TaprootBuilder},
};
use glyphteck_pool::{
    Action, History, MAX_OUTPUTS, Profile, Proposal, Verifier, VerifierSchedule, VerifierWindow,
};
use glyphteck_regtest::spending;
use rand::{RngCore, rngs::OsRng};
use sba_indexer::ChainSource;
use serde::{Deserialize, Serialize};
use std::time::Instant;

const ENVELOPE_TAG: &[u8; 4] = b"vsp1";
const CHUNK_LIMIT: usize = 520;
const SINK_SATS: u64 = 1_000;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarrierTranscript {
    blocks: Vec<String>,
}

fn schedule_for(profile: Profile, base_height: u32) -> Result<VerifierSchedule> {
    match profile {
        Profile::Sha256 => VerifierSchedule::new(
            Profile::Sha256,
            vec![
                VerifierWindow {
                    verifier: Verifier::Sha256V1,
                    activate_height: 0,
                    sunset_height: Some(base_height + 12),
                },
                VerifierWindow {
                    verifier: Verifier::Sha256V2,
                    activate_height: base_height + 10,
                    sunset_height: None,
                },
            ],
        ),
        Profile::Poseidon2 => Ok(VerifierSchedule::single(Verifier::Poseidon2V1)),
    }
}

struct EnvelopeLeaf {
    keypair: Keypair,
    leaf: ScriptBuf,
    control: Vec<u8>,
    commit_script: ScriptBuf,
    fee: u64,
}

impl EnvelopeLeaf {
    fn new(payload: &[u8]) -> Result<Self> {
        let secp = Secp256k1::new();
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let sk = SecretKey::from_slice(&raw)?;
        let keypair = Keypair::from_secret_key(&secp, &sk);
        let (xonly, _) = keypair.x_only_public_key();

        let mut b = ScriptBuf::builder()
            .push_x_only_key(&xonly)
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_FALSE)
            .push_opcode(OP_IF)
            .push_slice(ENVELOPE_TAG);
        for chunk in payload.chunks(CHUNK_LIMIT) {
            b = b.push_slice(PushBytesBuf::try_from(chunk.to_vec())?);
        }
        let leaf = b.push_opcode(OP_ENDIF).into_script();

        let spend_info = TaprootBuilder::new()
            .add_leaf(0, leaf.clone())
            .map_err(|e| anyhow::anyhow!("taproot tree: {e:?}"))?
            .finalize(&secp, xonly)
            .map_err(|_| anyhow::anyhow!("taproot finalize"))?;
        let control = spend_info
            .control_block(&(leaf.clone(), LeafVersion::TapScript))
            .context("missing control block")?
            .serialize();
        let commit_script = ScriptBuf::new_p2tr(&secp, xonly, spend_info.merkle_root());
        let est_vsize = 120 + (leaf.len() + control.len() + 80) / 4;
        let fee = (est_vsize as u64 * 2).max(CASH_FEE);
        Ok(Self {
            keypair,
            leaf,
            control,
            commit_script,
            fee,
        })
    }

    fn commit_output(&self) -> TxOut {
        TxOut {
            value: Amount::from_sat(self.fee + SINK_SATS),
            script_pubkey: self.commit_script.clone(),
        }
    }

    fn reveal(&self, commit_outpoint: OutPoint, sink: &Address) -> Result<Transaction> {
        let prevout = self.commit_output();
        let mut tx = spending(
            commit_outpoint,
            vec![TxOut {
                value: Amount::from_sat(SINK_SATS),
                script_pubkey: sink.script_pubkey(),
            }],
        );
        let leaf_hash = TapLeafHash::from_script(&self.leaf, LeafVersion::TapScript);
        let sighash = SighashCache::new(&tx).taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[prevout]),
            leaf_hash,
            TapSighashType::Default,
        )?;
        let secp = Secp256k1::new();
        let msg = Message::from_digest(*sighash.as_byte_array());
        let sig = secp.sign_schnorr_no_aux_rand(&msg, &self.keypair);
        tx.input[0].witness =
            Witness::from_slice(&[sig.as_ref(), self.leaf.as_bytes(), self.control.as_slice()]);
        Ok(tx)
    }
}

pub fn extract_envelope(tx: &Transaction) -> Result<Vec<u8>> {
    let input = tx.input.first().context("missing reveal input")?;
    let items: Vec<&[u8]> = input.witness.iter().collect();
    ensure!(items.len() >= 3, "missing tapscript witness");
    let script = Script::from_bytes(items[items.len() - 2]);
    let mut iter = script.instructions();
    let mut payload = Vec::new();
    let mut found = false;
    while let Some(inst) = iter.next() {
        let inst = inst?;
        if let Instruction::PushBytes(b) = inst
            && b.is_empty()
            && matches!(iter.next(), Some(Ok(Instruction::Op(OP_IF))))
            && matches!(iter.next(), Some(Ok(Instruction::PushBytes(tag))) if tag.as_bytes() == ENVELOPE_TAG)
        {
            found = true;
            for next in iter.by_ref() {
                match next? {
                    Instruction::PushBytes(chunk) => payload.extend_from_slice(chunk.as_bytes()),
                    Instruction::Op(OP_ENDIF) => break,
                    _ => anyhow::bail!("unexpected opcode inside vsp1 envelope"),
                }
            }
            break;
        }
    }
    ensure!(found, "missing vsp1 witness envelope");
    Ok(payload)
}

fn publish_reveal(node: &Node, miner: &Address, tx: &Transaction, height: u32) -> Result<()> {
    node.require_spendable(tx)
        .with_context(|| format!("unmodified bitcoin candidate for block {height}"))?;
    node.publish(tx)?;
    node.mine(1, miner)?;
    let mined = node.block(height)?;
    ensure!(mined.txdata.get(1) == Some(tx), "reveal tx mismatch");
    Ok(())
}

fn describe_tx(tx: &Transaction, fee: u64, proof_bytes: usize, title: &str) {
    println!(
        "unmodified-btc {title} {}  {} vB, {} WU, {} bytes, {fee} sats, {proof_bytes} proof bytes",
        tx.compute_txid(),
        tx.vsize(),
        tx.weight().to_wu(),
        serialize(tx).len()
    );
}

fn random_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    OsRng.fill_bytes(&mut k);
    k
}

pub fn create(profile: Profile) -> Result<CarrierTranscript> {
    // Runs on UNMODIFIED Bitcoin node (Node::start()), zero consensus patch.
    let node = Node::start()?;
    let miner = funding::address(&funding::wallet()?, 0)?;
    let sink = funding::address(&funding::wallet()?, 0)?;
    let coin = Coin::mine(&node)?;
    let coin_spends = Coin::mine(&node)?;
    node.mine(COINBASE_MATURITY, &miner)?;
    let base_height = node.rpc.tip()?.height;
    ensure!(base_height == COINBASE_MATURITY + 2);

    let v1 = profile.default_verifier();
    let v2 = match profile {
        Profile::Sha256 => Verifier::Sha256V2,
        Profile::Poseidon2 => Verifier::Poseidon2V1,
    };
    let schedule = schedule_for(profile, base_height)?;

    let a = Backup::new(profile);
    let b = Backup::new(profile);
    let other = Backup::new(profile);
    let one = Backup::new(profile);
    let compact_recipients: Vec<_> = (0..PUBLISHED)
        .map(|_| (Backup::new(profile), random_key()))
        .collect();
    let offchain_recipients: Vec<_> = (0..PUBLISHED).map(|_| Backup::new(profile)).collect();

    let dep1 = Proposal::deposit_with(v1, a.deposit(DEPOSIT)?);
    let dep2 = Proposal::deposit_with(v1, b.deposit(DEPOSIT)?);
    let dep3 = Proposal::deposit_with(v1, other.deposit(DEPOSIT)?);

    let leaf0 = EnvelopeLeaf::new(&dep1.encode_envelope()?)?;
    let leaf1 = EnvelopeLeaf::new(&dep2.encode_envelope()?)?;
    let leaf2 = EnvelopeLeaf::new(&dep3.encode_envelope()?)?;

    let commit_deps = coin.fund(vec![
        leaf0.commit_output(),
        leaf1.commit_output(),
        leaf2.commit_output(),
    ])?;
    publish_reveal(&node, &miner, &commit_deps, base_height + 1)?;
    let dep_commit_txid = commit_deps.compute_txid();

    let tx_open = leaf0.reveal(OutPoint::new(dep_commit_txid, 0), &sink)?;
    let tx_dep2 = leaf1.reveal(OutPoint::new(dep_commit_txid, 1), &sink)?;
    let tx_dep3 = leaf2.reveal(OutPoint::new(dep_commit_txid, 2), &sink)?;
    publish_reveal(&node, &miner, &tx_open, base_height + 2)?;
    publish_reveal(&node, &miner, &tx_dep2, base_height + 3)?;
    publish_reveal(&node, &miner, &tx_dep3, base_height + 4)?;

    let open_dep = match dep1.action {
        Action::Deposit(d) => d,
        _ => unreachable!(),
    };
    let mut h = History::from_metaprotocol_opening_with_schedule(
        schedule.clone(),
        v1,
        tx_open.input[0].previous_output,
        open_dep.clone(),
    )?;
    h.apply_proposal_at(base_height + 3, &dep2)?;
    h.apply_proposal_at(base_height + 4, &dep3)?;
    ensure!(h.balance() == 3 * DEPOSIT && h.notes().len() == 3);

    // 1. Single cold-receive payment (X-Wing recipient + 58 B compact self-change) under v1.
    let t0 = Instant::now();
    let single = a.pay(&h, &[(one.address(), PAYMENT)], 0)?;
    let single_time = t0.elapsed();

    // 2. 63-recipient batch using 58-byte pure-SHA-256 compact view-tagged memos under v1.
    let compact_targets: Vec<_> = compact_recipients
        .iter()
        .enumerate()
        .map(|(i, (r, shared_key))| {
            (
                Delivery::Compact {
                    owner: r.owner(),
                    shared_key: *shared_key,
                },
                PAYMENT + 11 * i as u64,
            )
        })
        .collect();
    let t1 = Instant::now();
    let (batch_compact, _) = b.pay_with(v1, &h, &compact_targets, 0, &[], &[])?;
    let batch_compact_time = t1.elapsed();

    // 3. 63-recipient batch using 1-byte off-chain memos under v1 (secrets delivered out-of-band).
    let offchain_targets: Vec<_> = offchain_recipients
        .iter()
        .enumerate()
        .map(|(i, r)| {
            (
                Delivery::OffChain { owner: r.owner() },
                PAYMENT + 17 * i as u64,
            )
        })
        .collect();
    let t2 = Instant::now();
    let (batch_offchain, offchain_hints) =
        other.pay_with(v1, &h, &offchain_targets, 0, &[], &[])?;
    let batch_offchain_time = t2.elapsed();

    println!(
        "unmodified-btc [{}] PQ proving: 1-recip {single_time:.2?}, {PUBLISHED}-recip compact {batch_compact_time:.2?}, {PUBLISHED}-recip offchain {batch_offchain_time:.2?}",
        profile.name()
    );

    // Build corrupted-proof copy of single payment.
    let mut corrupted = Proposal {
        verifier: single.verifier,
        action: single.action.clone(),
        proof: single.proof.clone(),
    };
    *corrupted.proof.last_mut().context("empty proof")? ^= 1;

    // For SHA-256, prove a valid V2 spend of `a`'s genesis note to test pre-activation rejection!
    let premature_v2 = if profile == Profile::Sha256 {
        Some(
            a.pay_with(
                Verifier::Sha256V2,
                &h,
                &[(Delivery::Cold(one.address()), PAYMENT)],
                0,
                &[],
                &[],
            )?
            .0,
        )
    } else {
        None
    };

    // Advance local state through blocks +8, +10, +11 to prepare hot-swap withdrawal & sunset test.
    let mut h_after = History::from_metaprotocol_opening_with_schedule(
        schedule.clone(),
        v1,
        tx_open.input[0].previous_output,
        open_dep,
    )?;
    h_after.apply_proposal_at(base_height + 3, &dep2)?;
    h_after.apply_proposal_at(base_height + 4, &dep3)?;
    h_after.apply_proposal_at(base_height + 8, &single)?;
    h_after.apply_proposal_at(base_height + 10, &batch_compact)?;
    h_after.apply_proposal_at(base_height + 11, &batch_offchain)?;

    // Verify all 63 compact recipients and all 63 off-chain recipients recover exact amounts!
    for ((wallet, key), (_, expected)) in compact_recipients.iter().zip(&compact_targets) {
        ensure!(wallet.one_with(&h_after, &[*key], &[])?.value == *expected);
    }
    for (wallet, (_, expected)) in offchain_recipients.iter().zip(&offchain_targets) {
        ensure!(
            wallet.one_with(&h_after, &[], &offchain_hints)?.value == *expected,
            "off-chain recipient recovery failed"
        );
    }
    println!(
        "all {PUBLISHED} compact-memo and {PUBLISHED} offchain-memo recipients verified exact recovery"
    );

    // First compact recipient's note was created under V1 at block +10.
    // Spend it under V1 (will be mined at block +12 AFTER V1 sunset -> rejected by indexer)
    // and under V2 (will be mined at block +13 -> accepted, ZERO coin migration!).
    let (recipient, recipient_key) = compact_recipients.into_iter().next().context("recipient")?;
    let sunset_v1 = if profile == Profile::Sha256 {
        Some(recipient.withdraw_with(v1, &h_after, WITHDRAW, EXIT_FEE, &[recipient_key], &[])?)
    } else {
        None
    };
    let t3 = Instant::now();
    let exit_v2 =
        recipient.withdraw_with(v2, &h_after, WITHDRAW, EXIT_FEE, &[recipient_key], &[])?;
    println!(
        "unmodified-btc [{}] hot-swap exit construction {:.2?} ({} proof bytes)",
        v2.name(),
        t3.elapsed(),
        exit_v2.proof.len()
    );

    let mut leaves = vec![
        EnvelopeLeaf::new(&corrupted.encode_envelope()?)?, // +6: corrupted proof (rejected)
        EnvelopeLeaf::new(
            &premature_v2
                .as_ref()
                .unwrap_or(&corrupted)
                .encode_envelope()?,
        )?, // +7: premature v2 (rejected on sha256)
        EnvelopeLeaf::new(&single.encode_envelope()?)?,    // +8: single payment v1 (accepted)
        EnvelopeLeaf::new(&single.encode_envelope()?)?,    // +9: duplicate nullifier (rejected)
        EnvelopeLeaf::new(&batch_compact.encode_envelope()?)?, // +10: 63-recip compact memos (accepted)
        EnvelopeLeaf::new(&batch_offchain.encode_envelope()?)?, // +11: 63-recip offchain memos (accepted)
        EnvelopeLeaf::new(&sunset_v1.as_ref().unwrap_or(&corrupted).encode_envelope()?)?, // +12: sunset v1 after height +12 (rejected on sha256)
        EnvelopeLeaf::new(&exit_v2.encode_envelope()?)?, // +13: hot-swapped v2 exit (accepted!)
    ];

    let commit_outputs: Vec<_> = leaves.iter().map(EnvelopeLeaf::commit_output).collect();
    let commit_spends = coin_spends.fund(commit_outputs)?;
    publish_reveal(&node, &miner, &commit_spends, base_height + 5)?;
    let spend_commit_txid = commit_spends.compute_txid();

    for (i, leaf) in leaves.drain(..).enumerate() {
        let tx = leaf.reveal(OutPoint::new(spend_commit_txid, i as u32), &sink)?;
        publish_reveal(&node, &miner, &tx, base_height + 6 + i as u32)?;
    }

    // Reorg drill: detach blocks +10..=+13, verify recipient loses note, reconsider and recover.
    let open_height = base_height + 2;
    let mut detached = Vec::new();
    for h_num in (base_height + 10)..=(base_height + 13) {
        detached.push(node.block(h_num)?.block_hash());
    }
    node.invalidate(detached[0])?;
    ensure!(node.rpc.tip()?.height == base_height + 9);
    let scan_before = scan_chain(&node, open_height, base_height + 9, &schedule)?;
    ensure!(
        recipient
            .scan_with(&scan_before, &[recipient_key], &[])?
            .is_empty(),
        "detached note survived reorg"
    );
    for hash in detached {
        node.reconsider(hash)?;
    }
    ensure!(node.rpc.tip()?.height == base_height + 13);
    let scan_after = scan_chain(&node, open_height, base_height + 13, &schedule)?;
    ensure!(
        recipient
            .one_with(&scan_after, &[recipient_key], &[])?
            .value
            == PAYMENT - WITHDRAW - EXIT_FEE,
        "backup recovery mismatch after hot-swap reorg"
    );

    let blocks = archive(&node, base_height + 13)?;
    node.stop()?;
    Ok(CarrierTranscript { blocks })
}

fn scan_chain(
    node: &Node,
    open_height: u32,
    through: u32,
    schedule: &VerifierSchedule,
) -> Result<History> {
    let open_tx = node
        .block(open_height)?
        .txdata
        .get(1)
        .context("open tx")?
        .clone();
    let open_prop = Proposal::decode_envelope(&extract_envelope(&open_tx)?)?;
    let Action::Deposit(open_dep) = open_prop.action else {
        anyhow::bail!("expected opening deposit");
    };
    let mut h = History::from_metaprotocol_opening_with_schedule(
        schedule.clone(),
        open_prop.verifier,
        open_tx.input[0].previous_output,
        open_dep,
    )?;
    for height in open_height + 1..=through {
        let block = node.block(height)?;
        if let Some(tx) = block.txdata.get(1)
            && let Ok(env) = extract_envelope(tx)
            && let Ok(prop) = Proposal::decode_envelope(&env)
        {
            let _ = h.apply_proposal_at(height, &prop);
        }
    }
    Ok(h)
}

impl CarrierTranscript {
    pub fn replay(&self) -> Result<()> {
        let base_height = COINBASE_MATURITY + 2;
        ensure!(
            self.blocks.len() == (base_height + 13) as usize,
            "unexpected carrier chain length"
        );
        // Replay on a fresh UNMODIFIED bitcoind (zero soft fork, zero wallet secrets).
        let node = Node::start()?;
        import(&node, &self.blocks)?;

        let tx_at = |h: u32| -> Result<Transaction> {
            let block: Block = deserialize(&hex::decode(&self.blocks[(h - 1) as usize])?)?;
            ensure!(block.txdata.len() == 2);
            Ok(block.txdata[1].clone())
        };

        let open_tx = tx_at(base_height + 2)?;
        let open_prop = Proposal::decode_envelope(&extract_envelope(&open_tx)?)?;
        let profile = open_prop.profile();
        let schedule = schedule_for(profile, base_height)?;
        let Action::Deposit(open_dep) = open_prop.action else {
            anyhow::bail!("missing opening deposit");
        };
        let mut h = History::from_metaprotocol_opening_with_schedule(
            schedule,
            open_prop.verifier,
            open_tx.input[0].previous_output,
            open_dep,
        )?;
        describe_tx(&open_tx, CASH_FEE, 0, "opening (compact self-memo)");

        for height in [base_height + 3, base_height + 4] {
            let tx = tx_at(height)?;
            let prop = Proposal::decode_envelope(&extract_envelope(&tx)?)?;
            h.apply_proposal_at(height, &prop)?;
            describe_tx(&tx, CASH_FEE, 0, "deposit");
        }
        ensure!(h.balance() == 3 * DEPOSIT && h.notes().len() == 3);

        // +6: Corrupted STARK proof rejected.
        let bad_tx = tx_at(base_height + 6)?;
        let bad_prop = Proposal::decode_envelope(&extract_envelope(&bad_tx)?)?;
        ensure!(
            h.apply_proposal_at(base_height + 6, &bad_prop).is_err(),
            "indexer accepted 1-bit corrupted STARK proof"
        );

        // +7: Premature V2 proof before activation height rejected (on SHA-256 schedule).
        let pre_tx = tx_at(base_height + 7)?;
        let pre_prop = Proposal::decode_envelope(&extract_envelope(&pre_tx)?)?;
        let Err(pre_err) = h.apply_proposal_at(base_height + 7, &pre_prop) else {
            anyhow::bail!("indexer accepted premature verifier before activation height");
        };
        if profile == Profile::Sha256 {
            ensure!(
                pre_err.to_string().contains("not active until"),
                "unexpected premature verifier error: {pre_err}"
            );
        }

        // +8: Single payment (cold X-Wing recipient + 58 B compact self-change) accepted.
        let single_tx = tx_at(base_height + 8)?;
        let single_prop = Proposal::decode_envelope(&extract_envelope(&single_tx)?)?;
        let single_proof_len = single_prop.proof.len();
        h.apply_proposal_at(base_height + 8, &single_prop)?;
        describe_tx(
            &single_tx,
            single_tx.vsize() as u64 * 2,
            single_proof_len,
            "single payment (X-Wing + compact change)",
        );

        // +9: Duplicate nullifier rejected.
        let dup_tx = tx_at(base_height + 9)?;
        let dup_prop = Proposal::decode_envelope(&extract_envelope(&dup_tx)?)?;
        let Err(dup_err) = h.apply_proposal_at(base_height + 9, &dup_prop) else {
            anyhow::bail!("indexer accepted duplicate nullifier");
        };
        ensure!(dup_err.to_string().contains("spent note"));

        // +10: 63-recipient batch with 58-byte pure-SHA-256 compact view-tagged memos.
        let compact_tx = tx_at(base_height + 10)?;
        let compact_prop = Proposal::decode_envelope(&extract_envelope(&compact_tx)?)?;
        let compact_proof_len = compact_prop.proof.len();
        let Action::Spend(ref cs) = compact_prop.action else {
            anyhow::bail!("expected compact batch spend");
        };
        ensure!(cs.anchor == 3 && cs.notes.len() == MAX_OUTPUTS);
        h.apply_proposal_at(base_height + 10, &compact_prop)?;
        println!(
            "unmodified-btc compact-memo batch: {:.2} vB per intended recipient (58 B view-tagged memos)",
            compact_tx.vsize() as f64 / PUBLISHED as f64
        );
        describe_tx(
            &compact_tx,
            compact_tx.vsize() as u64 * 2,
            compact_proof_len,
            "batched payment (compact memos)",
        );

        // +11: 63-recipient batch with 1-byte off-chain memos.
        let offchain_tx = tx_at(base_height + 11)?;
        let offchain_prop = Proposal::decode_envelope(&extract_envelope(&offchain_tx)?)?;
        let offchain_proof_len = offchain_prop.proof.len();
        let Action::Spend(ref os) = offchain_prop.action else {
            anyhow::bail!("expected offchain batch spend");
        };
        ensure!(os.anchor == 3 && os.notes.len() == MAX_OUTPUTS);
        h.apply_proposal_at(base_height + 11, &offchain_prop)?;
        println!(
            "unmodified-btc offchain-memo batch: {:.2} vB per intended recipient (1 B off-chain tag)",
            offchain_tx.vsize() as f64 / PUBLISHED as f64
        );
        describe_tx(
            &offchain_tx,
            offchain_tx.vsize() as u64 * 2,
            offchain_proof_len,
            "batched payment (off-chain memos)",
        );

        // +12: Valid V1 spend mined AFTER V1 sunset rejected by indexer (on SHA-256 schedule).
        let sunset_tx = tx_at(base_height + 12)?;
        let sunset_prop = Proposal::decode_envelope(&extract_envelope(&sunset_tx)?)?;
        let Err(sunset_err) = h.apply_proposal_at(base_height + 12, &sunset_prop) else {
            anyhow::bail!("indexer accepted sunsetted verifier");
        };
        if profile == Profile::Sha256 {
            ensure!(
                sunset_err.to_string().contains("sunset"),
                "unexpected sunset verifier error: {sunset_err}"
            );
        }

        // +13: Hot-swapped V2 withdrawal of a note created under V1 (zero coin migration!).
        let exit_tx = tx_at(base_height + 13)?;
        let exit_prop = Proposal::decode_envelope(&extract_envelope(&exit_tx)?)?;
        let exit_proof_len = exit_prop.proof.len();
        if profile == Profile::Sha256 {
            ensure!(exit_prop.verifier == Verifier::Sha256V2);
        }
        h.apply_proposal_at(base_height + 13, &exit_prop)?;
        describe_tx(
            &exit_tx,
            exit_tx.vsize() as u64 * 2,
            exit_proof_len,
            &format!("hot-swapped withdrawal [{}]", exit_prop.verifier.name()),
        );

        ensure!(h.balance() == 3 * DEPOSIT - WITHDRAW - EXIT_FEE);
        if profile == Profile::Sha256 {
            println!(
                "unmodified-btc [{}] replay verified {} blocks, {} sats remaining; corrupted STARK, premature v2, duplicate spend, and post-sunset v1 all rejected while v2 spent a v1 note with zero migration",
                h.profile().name(),
                self.blocks.len(),
                h.balance()
            );
        } else {
            println!(
                "unmodified-btc [{}] replay verified {} blocks, {} sats remaining; corrupted STARK and duplicate spend rejected",
                h.profile().name(),
                self.blocks.len(),
                h.balance()
            );
        }
        node.stop()
    }
}
