use super::*;
use crate::StockRound;
use std::path::Path;

#[test]
#[ignore = "requires stock bitcoind, public recording only"]
fn collection_receipt_needs_the_exact_confirming_branch() -> Result<()> {
    use crate::trial::Sponsor;
    use glyphteck_regtest::Engine;
    let round = StockRound::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/regtest.json"
    ))?;
    let chain = Chain::confirmed(&round.blocks)?;
    let (receipt, _) = round.verified()?;
    assert_eq!(receipt.tip, chain.tip);

    // Confirm exactly the same spends at the same height with a different
    // coinbase. Even the set of application outputs remains unchanged.
    let node = RegtestNode::import(Engine::Stock, &round.blocks[..round.blocks.len() - 1])?;
    let last = Chain::decode(&round.blocks[round.blocks.len() - 1..])?;
    let spends = &last[0].txdata[1..];
    ensure!(!spends.is_empty());
    for (tx, &fee) in spends
        .iter()
        .zip(&chain.fees[chain.fees.len() - spends.len()..])
    {
        node.admit(tx, fee)?;
    }
    node.mine(1, &Sponsor::generate().address())?;
    let (height, other) = node.tip()?;
    assert_eq!(height as usize, round.blocks.len());
    assert_ne!(other, receipt.tip);
    let block = node.block(height)?;
    assert_eq!(block.txdata.len() - 1, spends.len());
    assert!(spends.iter().all(|tx| block.txdata[1..].contains(tx)));
    for coin in chain.live.values() {
        ensure!(node.unspent_at(coin, other)?);
    }
    let mismatch = chain
        .verify(&node, &round.unspent_scripts)
        .err()
        .context("accepted a different tip")?;
    assert_eq!(
        mismatch.to_string(),
        "recording does not match selected tip"
    );
    node.stop()
}

#[test]
fn payouts_and_service_spends_follow_outpoints_in_any_order() -> Result<()> {
    for &(name, _, _) in crate::recordings::RECORDINGS {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(format!("{name}.json"));
        let chain = Chain::confirmed(&StockRound::read(path)?.blocks)?;
        let paid = chain.settled()?;
        let payouts = &paid.settlement.payouts;
        let publisher = &paid.publisher;
        let end = chain.terms.scheduled_spends();
        let mut spends = chain.txs[end..].to_vec();
        assert_eq!(spends.len(), chain.terms.collections());
        assert_eq!(chain.scheduled_height(end - 1), Some(chain.terms.settled()));
        assert_eq!(chain.scheduled_height(end), None);
        let check = |txs: &[Transaction]| check_collections(txs, payouts, publisher);
        let net = check(&spends)?;
        assert_eq!(net == 0, publisher.is_empty());
        spends.reverse();
        assert_eq!(check(&spends)?, net);
        assert!(check(&spends[1..]).is_err());
        let mut repeated = spends.clone();
        repeated.push(spends[0].clone());
        assert!(check(&repeated).is_err());
        let mut changed = spends.clone();
        changed[0].output[0].value = bitcoin::Amount::ZERO;
        assert!(check(&changed).is_err());
        let mut foreign = spends;
        foreign[0].input[0].previous_output = OutPoint::null();
        assert!(check(&foreign).is_err());
    }
    Ok(())
}
