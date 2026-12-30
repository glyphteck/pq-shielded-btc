//! Independent expectations for the published research recording.
use crate::{chain::state_fee, p2mr, program::Images};
use bitcoin::{Block, blockdata::constants::COINBASE_MATURITY};
const SOURCES: u32 = 5;
const FIRST: u32 = COINBASE_MATURITY + SOURCES + 1;
const PAY: u32 = FIRST + 4;
const FORWARD: u32 = PAY + 4;
const START_SPLIT: u32 = FORWARD + 1;
const ISSUE: u32 = START_SPLIT + 1;
const EXIT: u32 = ISSUE + 1;
const REDEEM: u32 = EXIT + 1;
const CASH: u32 = REDEEM + 2;
const UNIT: u64 = 1_000_000;
// The deposit includes one pool transition fee.
const DEPOSIT: u64 = 4 * UNIT + PROOF_FEE;
const PAYOUTS: [(u32, usize); 4] = [(PAY + 3, 1), (EXIT, 1), (REDEEM, 1), (REDEEM + 1, 0)];

use super::*;

// Run every funded signature through the wallet's current implementation
// and the independent implementation in the signet wallet library.
fn check_signature(tx: &Transaction, spent: &[bitcoin::TxOut]) -> Result<()> {
    use bdk_wallet::shrincs::scheme;
    p2mr::verify_owner(tx, spent)?;
    let witness = &tx.input[0].witness;
    let leaf = bitcoin::Script::from_bytes(&witness[1]);
    let digest = p2mr::message(tx, spent, p2mr::leaf_hash(leaf))?;
    let pk = scheme::PublicKey::from_slice(&witness[1][1..49])?;
    ensure!(
        scheme::verify(&digest, &witness[0], p2mr::CONTEXT, &pk),
        "independent verification failed"
    );
    Ok(())
}

fn recording() -> Result<Round> {
    Round::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/funded-regtest.json"
    ))
}

#[test]
#[ignore = "requires glyphteck-proof-regtestd on PATH, no prover"]
fn pruned_wallet_replays_only_the_selected_verified_prefix() -> Result<()> {
    let round = Round::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/funded-paired.json"
    ))?;
    let (height, tip) = (
        105,
        "4d78d74ff15aa560e882cce1d173220d1c62861cda833635b092480cf3663f4d".parse()?,
    );
    let saved = Backup::new(&[4; 32])?;
    let witness = round.wallet_at(height, tip, &saved)?;
    let pool = round.pool_at(height, tip)?;
    assert_eq!(witness.root(), pool.0.tip.state.root());
    assert_eq!((witness.notes(), witness.sats()?), (0, 0));
    assert!(witness.path_bytes()? < borsh::object_length(&pool.0.tip.state)?);
    assert!(round.wallet_at(height - 1, tip, &saved).is_err());
    assert!(round.wallet_at(height + 1, tip, &saved).is_err());
    Ok(())
}

#[test]
#[ignore = "requires glyphteck-proof-regtestd on PATH, no prover"]
fn a_checked_pool_can_resume_from_before_the_first_payment() -> Result<()> {
    let round = recording()?;
    let node = Node::import(Engine::Proof, round.blocks())?;
    let tip = node.tip()?;
    let before = node.block(PAY - 1)?.block_hash();
    let later = History::default().extend(&node)?;
    let mut checkpoint = History::default();
    node.check_rollback(PAY, |short| {
        assert!(later.extend(short).is_err());
        checkpoint = History::recording(short, &round.blocks[..PAY as usize - 1])?;
        assert_eq!(checkpoint.point()?, (PAY - 1, before));
        assert_eq!(checkpoint.pool.as_ref().unwrap().deliveries.len(), 4);
        assert!(History::default().extend(short)?.finish().is_err());
        Ok(())
    })?;
    let (receipt, restored) = checkpoint.extend(&node)?.finish()?;
    assert_eq!((receipt.blocks, receipt.tip), (tip.0 as usize, tip.1));
    assert_eq!((receipt.all.signatures, receipt.all.proofs), (9, 12));
    assert!(restored.deliveries.len() > 4);
    node.stop()?;

    let snapshot = round.pool_at(PAY - 1, before)?;
    assert_eq!(snapshot.0.deliveries.len(), 4);
    assert!(round.pool_at(PAY - 1, tip.1).is_err());
    assert!(round.pool_at(tip.0 + 1, tip.1).is_err());
    Ok(())
}

#[test]
fn both_programs_share_one_chain_and_only_their_expected_funding() -> Result<()> {
    let round = recording()?;
    let images = Images::pinned()?;
    let tx = |h: u32| -> Result<Transaction> {
        let raw = hex::decode(&round.blocks[h as usize - 1])?;
        let block: Block = bitcoin::consensus::deserialize(&raw)?;
        Ok(block.txdata[usize::from(h >= FIRST)].clone())
    };
    for (first, steps, image) in [
        (
            FIRST,
            (FIRST + 1..=FORWARD).chain([EXIT]).collect::<Vec<_>>(),
            images.pool,
        ),
        (START_SPLIT, vec![ISSUE, REDEEM, REDEEM + 1], images.split),
    ] {
        let mut prev = tx(first)?;
        let origin = Coin::at(&tx(if first == FIRST { 1 } else { SOURCES })?, 0)?;
        assert_eq!(prev.input.len(), 1);
        assert_eq!(prev.input[0].previous_output, origin.point);
        check_signature(&prev, &[origin.output])?;
        assert_eq!(prev.vsize() as u64 * RATE, owner_fee(&prev));
        assert!(glyphteck_binding::is_proof(
            prev.output[0].script_pubkey.as_bytes()
        ));
        if first == FIRST {
            assert_eq!(prev.output[0].value.to_sat(), DEPOSIT);
            assert_eq!(
                prev.output[1].value.to_sat(),
                SUBSIDY - DEPOSIT - owner_fee(&prev)
            );
            assert!(bdk_wallet::p2mr::is_p2mr(&prev.output[1].script_pubkey));
        }
        for h in steps {
            let spend = tx(h)?;
            let deposit = h < PAY;
            assert_eq!(spend.input.len(), 1 + usize::from(deposit));
            let source = &spend.input[usize::from(deposit)];
            assert_eq!(source.previous_output, Coin::at(&prev, 0)?.point);
            let witness = &source.witness;
            assert_eq!(witness.len(), 4);
            assert_eq!(&witness[0], &image);
            let state: Hash = witness[1].try_into()?;
            assert_eq!(
                prev.output[0].script_pubkey.as_bytes(),
                glyphteck_binding::lock(image, state)
            );
            if deposit {
                let extra = Coin::at(&tx(h - FIRST + 1)?, 0)?;
                assert_eq!(spend.input[0].previous_output, extra.point);
                check_signature(&spend, &[extra.output, prev.output[0].clone()])?;
                assert_eq!(
                    spend.output[0].value.to_sat(),
                    prev.output[0].value.to_sat() + DEPOSIT
                );
                assert!(bdk_wallet::p2mr::is_p2mr(&spend.output[1].script_pubkey));
                assert_eq!(
                    spend.output[1].value.to_sat(),
                    SUBSIDY - DEPOSIT - state_fee(true)
                );
            }
            if h == PAY + 3 {
                // Sixteen million principal sats, less the first public withdrawal.
                assert_eq!(spend.output[0].value.to_sat(), 15 * UNIT);
                assert_eq!(spend.output[1].value.to_sat(), UNIT);
            }
            assert!(spend.weight().to_wu() <= 400_000);
            let total = prev.output[0].value.to_sat() + if deposit { SUBSIDY } else { 0 };
            let paid: u64 = spend.output.iter().map(|o| o.value.to_sat()).sum();
            assert_eq!(total - paid, state_fee(deposit));
            assert!(state_fee(deposit) >= RATE * spend.vsize() as u64);
            prev = spend;
        }
    }
    for (i, (height, output)) in PAYOUTS.into_iter().enumerate() {
        let from = Coin::at(&tx(height)?, output)?;
        let spend = tx(CASH + i as u32)?;
        assert_eq!(spend.input.len(), 1);
        assert_eq!(spend.input[0].previous_output, from.point);
        check_signature(&spend, std::slice::from_ref(&from.output))?;
        assert_eq!(spend.output.len(), 1);
        assert!(bdk_wallet::p2mr::is_p2mr(&spend.output[0].script_pubkey));
        assert_eq!(
            spend.output[0].value.to_sat() + owner_fee(&spend),
            from.sats()
        );
        assert_eq!(spend.vsize() as u64 * RATE, owner_fee(&spend));
    }
    Ok(())
}
