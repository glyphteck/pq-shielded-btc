//! Public signet invoices, with no connection to a public node or wallet.
use super::*;
use crate::{
    ledger::Envelope,
    plan::Terms,
    pqsb::pay,
    settlement::{backing, data, invoice},
    wallet::Wallet,
};
use bitcoin::OutPoint;
use glyphteck_regtest::spending;

#[test]
fn a_derived_signet_invoice_fits_one_short_data_output() -> Result<()> {
    let terms = Terms::new(1, 0, 2, crate::witness::Layout::p2wsh(140))?;
    let wallet = Wallet::new();
    let note = Envelope::Deposit(wallet.issue(86_432, crate::ledger::DepositKind::Derived)?);
    let (out, bytes) = invoice(terms, &note, [7; 32])?;
    assert_eq!(bytes.len(), 77);
    let request = Request::new(out, bytes.clone())?;
    let tx = spending(OutPoint::null(), vec![request.output()?, data(bytes)?]);
    assert_eq!(tx.output.last().unwrap().script_pubkey.len(), 80);
    let (_, found) = backing(terms, &tx)?;
    assert_eq!(found, note);
    Ok(())
}

#[test]
fn a_sponsor_controls_change_but_not_the_note_or_its_value() -> Result<()> {
    let terms = Terms::new(1, 0, 2, crate::witness::Layout::p2wsh(140))?;
    let wallet = Wallet::new();
    let note = Envelope::Deposit(wallet.deposit(86_432)?);
    let (out, bytes) = invoice(terms, &note, [7; 32])?;
    let req = Request::new(out.clone(), bytes.clone())?;
    assert!(req.address.starts_with("tb1"));
    assert_eq!(req.sats, 86_432 + 276_110 + 5_000 + 2_336);
    assert_eq!(req.output()?, out);
    assert_eq!(req.data, hex::encode(&bytes));

    let mut tx = spending(OutPoint::null(), vec![req.output()?, data(bytes)?]);
    for with_change in [false, true] {
        if with_change {
            tx.output.insert(1, pay([9; 32], 150_000));
        }
        let (coin, found) = backing(terms, &tx)?;
        assert_eq!(coin.point, OutPoint::new(tx.compute_txid(), 0));
        assert_eq!(coin.output, out);
        assert_eq!(found.encode()?, note.encode()?);
    }
    let mut short = tx.clone();
    short.output[0].value -= Amount::ONE_SAT;
    assert!(backing(terms, &short).is_err());
    tx.output.swap(1, 2);
    assert!(backing(terms, &tx).is_err());
    let mut other = req;
    other.address = Address::from_script(&out.script_pubkey, Network::Bitcoin)?.to_string();
    assert!(other.output().is_err());
    Ok(())
}

#[test]
fn a_collection_requires_a_distinct_usable_address_and_budget() -> Result<()> {
    let mut coin = Coin {
        point: OutPoint::null(),
        output: pay([1; 32], 100_000),
    };
    assert!(recipient(&coin, coin.output.script_pubkey.clone()).is_err());
    assert!(recipient(&coin, ScriptBuf::new()).is_err());
    let destination = pay([2; 32], 0).script_pubkey;
    let outputs = recipient(&coin, destination.clone())?;
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0].value.to_sat() + fee(&outputs), coin.sats());
    coin.output.value = Amount::from_sat(fee(&outputs) + 1);
    assert!(recipient(&coin, destination).is_err());
    Ok(())
}

#[test]
#[ignore = "uses fresh disposable keys and real PQSB signatures on disconnected stock regtest"]
fn a_returning_funder_can_reclaim_before_and_after_parent_authorization() -> Result<()> {
    use crate::witness::WitnessPlan;
    use glyphteck_regtest::{Engine, RegtestNode};

    for (label, after_parent) in [("deposit-reclaim", false), ("reserve-reclaim", true)] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(label);
        Store::run("reclaim", &path, |store| {
            let owner = Key::issue(store, "coin-0", Purpose::Individual)?;
            let to = Key::issue(store, "destination", Purpose::Individual)?
                .script
                .to_p2wsh();
            let address = Address::p2wsh(&owner.script, Network::Regtest);
            let node = RegtestNode::matured(Engine::Stock, store, &[address])?;
            let source = Coin::at(&node.block(1)?.txdata[0], 0)?;
            // A subsidy funds the owner directly. This isolates the two spend
            // rights from invoice construction, payment proving and settlement.
            if after_parent {
                let reserve = Key::issue(store, "coin-1", Purpose::Joint)?;
                let service = Key::issue(store, "service", Purpose::Individual)?;
                let terms = Terms::new(1, 0, 1, crate::witness::Layout::p2wsh(1))?;
                let parts = WitnessPlan::new(terms, vec![7; terms.capacity()])?;
                let value = source.sats() - parts.cost_per_funder()?;
                let outputs = parts.parent_outputs(
                    0,
                    &source,
                    pay(reserve.address(), value),
                    Some(service.address()),
                )?;
                let authorized = owner.sign(&source, outputs)?;
                assert_eq!(
                    Key::restore(store.existing("coin-0")?)?.completed()?,
                    Some(authorized)
                );
            }
            let limit = NonZeroU32::new(32).unwrap();
            let tip = node.chain_tip()?;
            let recovered = prepare_refund(&node, store, tip, source.clone(), to.clone(), limit)?;
            assert_eq!(recovered.len(), 1 + usize::from(after_parent));
            assert_eq!(recovered.last().unwrap().output[0].script_pubkey, to);
            assert_eq!(
                prepare_refund(&node, store, tip, source.clone(), to.clone(), limit)?,
                recovered
            );
            assert!(
                prepare_refund(
                    &node,
                    store,
                    tip,
                    source.clone(),
                    pay([11; 32], 0).script_pubkey,
                    limit
                )
                .is_err()
            );
            let package = recovered
                .iter()
                .map(|tx| (tx, fee(&tx.output)))
                .collect::<Vec<_>>();
            node.check_package(&package)?;
            for (tx, expected) in package {
                node.broadcast_and_mine(tx, node.height()? + 1, expected)?;
            }
            assert!(!node.unspent(&source)?);
            assert!(node.unspent(&Coin::at(recovered.last().unwrap(), 0)?)?);
            node.stop()
        })?;
    }
    Ok(())
}

#[test]
#[ignore = "requires stock bitcoind and replays a signed recording"]
fn reclaim_observes_a_pending_parent_and_a_spent_reserve() -> Result<()> {
    use crate::{StockRound, chain::Chain, pqsb::verify_inputs};
    use glyphteck_regtest::{Engine, RegtestNode};

    let round = StockRound::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/regtest.json"
    ))?;
    let blocks = Chain::decode(&round.blocks)?;
    let terms = Terms::from_blocks(&blocks)?;
    let ready = terms.ready() as usize;
    let funded = Chain::from_blocks(blocks[..ready].to_vec(), terms)?;
    let mut index = FundingProof::regtest(&funded)?.index;
    let view = index.verify(Network::Regtest, index.tip()?)?;
    let node = RegtestNode::import(Engine::Stock, &funded.blocks)?;
    let parents = blocks[ready..ready + terms.funders]
        .iter()
        .map(|b| &b.txdata[1])
        .collect::<Vec<_>>();
    let parent = parents[0];
    let source = Coin::at(view.transaction(parent.input[0].previous_output.txid)?, 0)?;
    let package = std::slice::from_ref(parent);
    refund::require_source(&node, view.checkpoint(), &source, None)?;
    refund::require_source(&node, view.checkpoint(), &source, Some(parent))?;
    assert_eq!(refund::remaining(&node, &view, package)?, package);
    node.admit(parent, fee(&parent.output))?;
    assert!(refund::require_source(&node, view.checkpoint(), &source, None).is_err());
    refund::require_source(&node, view.checkpoint(), &source, Some(parent))?;
    assert!(refund::remaining(&node, &view, package)?.is_empty());
    let mut changed = parent.clone();
    changed.input[0].witness.clear();
    assert!(refund::require_source(&node, view.checkpoint(), &source, Some(&changed)).is_err());
    assert!(refund::remaining(&node, &view, &[changed]).is_err());

    for tx in &parents[1..] {
        node.admit(tx, fee(&tx.output))?;
    }
    node.mine_empty(1)?;
    // The payout may still be unchanged. A decision using an index
    // behind the local node must wait for a refreshed chain view.
    assert!(refund::remaining(&node, &view, package).is_err());
    assert!(refund::require_source(&node, view.checkpoint(), &source, Some(parent)).is_err());
    index.append(&node.block(node.height()?)?)?;
    let view = index.verify(Network::Regtest, index.tip()?)?;
    assert!(refund::require_source(&node, view.checkpoint(), &source, None).is_err());
    refund::require_source(&node, view.checkpoint(), &source, Some(parent))?;
    assert!(refund::remaining(&node, &view, package)?.is_empty());

    let reserves = parents
        .iter()
        .map(|p| Coin::at(p, 0))
        .collect::<Result<Vec<_>>>()?;
    let tx = &blocks[terms.published() as usize].txdata[1];
    let cost = verify_inputs(&reserves, tx, &tx.output, Purpose::Joint)?;
    node.admit(tx, cost)?;
    assert!(refund::require_source(&node, view.checkpoint(), &source, Some(parent)).is_err());
    node.mine_empty(1)?;
    assert!(refund::require_source(&node, node.chain_tip()?, &source, Some(parent)).is_err());
    node.stop()
}
