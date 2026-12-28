//! Compare two anchor policies on synthetic P2WSH(OP_TRUE) coins. This
//! control has no wallet keys, shielded proofs or connection to any peer.
//! The two deposits and fee inputs have the same combined value.
use super::*;
use bitcoin::{Network, ScriptBuf, blockdata::constants::COINBASE_MATURITY};

#[test]
#[ignore = "needs a stock bitcoind on a disposable regtest chain"]
fn compare_prepaid_and_ephemeral_anchors() -> Result<()> {
    const PAYOUT: u64 = 100_000;
    const PACKAGE_FEE: u64 = 1_000;
    const SETUP_FEE: u64 = 1_000;
    const COLLECTION_FEE: u64 = 200;
    let node = RegtestNode::start(Engine::Stock)?;
    let script = ScriptBuf::from_bytes(vec![0x51]); // OP_TRUE
    let address = Address::p2wsh(&script, Network::Regtest);
    let output = |sats| TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: address.script_pubkey(),
    };
    let spend = |coin: &Coin, outputs| {
        let mut tx = spending(coin.point, outputs);
        tx.input[0].witness.push(script.as_bytes());
        tx
    };
    node.mine(1, &address)?;
    node.mine_empty(COINBASE_MATURITY)?;
    let source = Coin::at(&node.block(1)?.txdata[0], 0)?;
    let anchor = ScriptBuf::new_p2a();
    let priced = anchor.minimal_non_dust().to_sat();
    let prepaid = 300;
    let half = (source.sats() - SETUP_FEE) / 2;
    let change = half - PAYOUT - PACKAGE_FEE;
    let mut funding = vec![];
    for reserve in [prepaid + priced, 0] {
        funding.push(output(PAYOUT + reserve));
        funding.push(output(half - PAYOUT - reserve));
    }
    let setup = spend(&source, funding);
    node.broadcast_and_mine(&setup, node.height()? + 1, SETUP_FEE)?;

    for (slot, version, fee, value) in [(0, Version::TWO, prepaid, priced), (2, Version(3), 0, 0)] {
        let deposit = Coin::at(&setup, slot)?;
        let sponsor = Coin::at(&setup, slot + 1)?;
        let mut parent = spend(
            &deposit,
            vec![
                output(PAYOUT),
                TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: anchor.clone(),
                },
            ],
        );
        parent.version = version;
        let mut child = spend(&sponsor, vec![output(change)]);
        child.version = version;
        child.input.push(TxIn {
            previous_output: Coin::at(&parent, 1)?.point,
            ..TxIn::default()
        });
        let collect = spend(
            &Coin::at(&parent, 0)?,
            vec![output(PAYOUT - COLLECTION_FEE)],
        );
        let extra = sponsor.sats() - change;
        assert_eq!(deposit.sats() - PAYOUT - value, fee);
        assert_eq!(fee + value + extra, PACKAGE_FEE);
        let ephemeral = value == 0;
        if ephemeral {
            // The normal watcher requires a successful dry run. Verify
            // Core's different aggregate admission rule here in isolation.
            let package = [serialize_hex(&parent), serialize_hex(&child)];
            let test: Vec<Acceptance> = node.rpc("testmempoolaccept", [&package])?;
            assert_eq!(test.len(), 2);
            assert_eq!(test[0].allowed, Some(false));
            assert_eq!(test[0].reason.as_deref(), Some("min relay fee not met"));
            assert!(node.policy_rejection(&parent)?.is_some());
            assert!(
                node.check_package(&[(&parent, fee), (&collect, COLLECTION_FEE)])
                    .is_err()
            );
            #[derive(Deserialize)]
            struct Submission {
                package_msg: String,
            }
            let submitted: Submission = node.rpc("submitpackage", [package])?;
            assert_eq!(submitted.package_msg, "success");
        } else {
            node.check_spend(&parent, fee)?;
            node.check_package(&[(&parent, fee), (&collect, COLLECTION_FEE)])?;
            node.admit_package((&parent, fee), (&child, value + extra))?;
        }
        let seen = node.pending_spends(&[deposit.point, sponsor.point])?;
        assert!(seen.contains(&parent)? && seen.contains(&child)?);
        // The same ordinary v2 payout cannot spend an unconfirmed v3 parent.
        if ephemeral {
            assert_eq!(
                node.policy_rejection(&collect)?.as_deref(),
                Some("TRUC-violation")
            );
        } else {
            node.check_spend(&collect, COLLECTION_FEE)?;
        }
        node.mine_empty(1)?;
        let block = node.block(node.height()?)?;
        assert_eq!(&block.txdata[1..], &[parent.clone(), child.clone()]);
        node.broadcast_and_mine(&collect, node.height()? + 1, COLLECTION_FEE)?;
        assert!(node.unspent(&Coin::at(&collect, 0)?)?);
        assert!(node.unspent(&Coin::at(&child, 0)?)?);
        println!(
            "v{}: parent {} vB, child {} vB, anchor {value}, fee input contributes {extra} sats, collection {} vB",
            version.0,
            parent.vsize(),
            child.vsize(),
            collect.vsize()
        );
    }
    node.stop()
}
