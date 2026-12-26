use super::*;
use bitcoin::{Network, blockdata::constants::genesis_block};
use sba_core::envelope::CANDIDATE_PREFIX;
use sba_indexer::carrier::carrier_output;

#[test]
fn both_readers_require_one_committed_carrier() -> Result<()> {
    let mut block = genesis_block(Network::Regtest);
    let output = carrier_output(&CANDIDATE_PREFIX);
    block.txdata[0].output = vec![output.clone()];
    ensure!(funding::carrier(&block).is_err(), "stale merkle root");
    block.header.merkle_root = block.compute_merkle_root().context("root")?;
    assert_eq!(funding::carrier(&block)?.1, CANDIDATE_PREFIX);
    block.txdata[0].output.push(output);
    block.header.merkle_root = block.compute_merkle_root().context("root")?;
    ensure!(funding::carrier(&block).is_err(), "ambiguous carrier");
    Ok(())
}

#[test]
fn fresh_node_can_replay_the_payment_without_wallet_seeds() -> Result<()> {
    let (bundle, scan) = create()?;
    assert_eq!(scan.received + scan.change, VALUE);
    assert_eq!(scan.remaining + WITHDRAWAL, scan.received);
    let mut public: Bundle = serde_json::from_slice(&serde_json::to_vec(&bundle)?)?;
    let replay = public.replay()?;
    assert_eq!(replay.withdrawn, WITHDRAWAL);
    assert_ne!(replay.payment, replay.withdrawal);
    assert_ne!(replay.withdrawal, replay.payout);
    public
        .blocks
        .swap(FIRST_ATTEMPT as usize, FIRST_ATTEMPT as usize + 1);
    ensure!(public.replay().is_err(), "reordered history");
    public.deployment.transfer_vk_id[0] ^= 1;
    ensure!(public.indexer().is_err(), "substituted verifying key");
    Ok(())
}
