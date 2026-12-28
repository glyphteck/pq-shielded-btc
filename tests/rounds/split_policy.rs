//! Isolate the Bitcoin part of a close. This unit starts with known
//! payouts and tests real cosigning, recovery, relay and confirmation.
//! No payment assertions are made here. The full rounds in fanout.rs
//! separately require Book::close to verify the private ledger.
use super::*;
use crate::{channel::ExitPlan, trial::Sponsor};
use bitcoin::blockdata::constants::COINBASE_MATURITY;

#[test]
#[ignore = "stock bitcoind, disposable ECDSA keys, no private proofs or one-time signatures"]
fn compare_signed_split_paths_on_stock_core() -> Result<()> {
    let same = &[AMOUNT; PAYOUTS][..];
    let repeated = &[
        210_000, 210_000, 210_000, 210_000, 290_000, 290_000, 290_000, 290_000,
    ][..];
    let cases = [
        (Shape::Flat, RootFee::Fixed, same, 1),
        (Shape::Groups(3), RootFee::Fixed, same, 1),
        (Shape::Binary, RootFee::Fixed, same, 1),
        (Shape::Binary, RootFee::Anchor, same, 1),
        (Shape::TwoAmounts(2), RootFee::Fixed, repeated, 8),
    ];
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("split-policy-{}", rand::random::<u64>()));
    Store::run("split-policy", &path, |store| {
        let node = RegtestNode::start(Engine::Stock)?;
        let sources = cases.map(|_| Sponsor::generate());
        for source in &sources {
            node.mine(1, &source.address())?;
        }
        node.mine_empty(COINBASE_MATURITY)?;
        for (i, ((shape, price, amounts, inputs), source)) in
            cases.into_iter().zip(sources).enumerate()
        {
            let subsidy = Coin::at(&node.block(u32::try_from(i + 1)?)?.txdata[0], 0)?;
            exercise(
                store,
                &node,
                (source, subsidy),
                (shape, price),
                amounts,
                inputs,
            )?;
        }
        node.stop()
    })
}

fn exercise(
    store: &Store,
    node: &RegtestNode,
    (source, subsidy): (Sponsor, Coin),
    (shape, price): (Shape, RootFee),
    amounts: &[u64],
    inputs: usize,
) -> Result<()> {
    let mut owners = (0..amounts.len())
        .map(|slot| -> Result<_> {
            let name = format!("key-{}-{slot}", subsidy.point.txid);
            let secret = party(store, &name)?;
            let member = Member {
                cosigner: PublicKey::from_secret_key(&Secp256k1::new(), &secret),
                recipient: Sponsor::generate().destination(),
            };
            Ok((member, store.existing(&name)?))
        })
        .collect::<Result<Vec<_>>>()?;
    owners.sort_by_key(|(m, _)| m.recipient);
    let refunds = (0..inputs)
        .map(|_| Refund {
            key: pair().0,
            recovery: Sponsor::generate().destination(),
        })
        .collect();
    let plan = Plan::new(
        shape,
        owners.iter().map(|(m, _)| *m).collect(),
        refunds,
        EXPIRY,
        price,
    )?;
    let budget = plan.budget();
    let terms = DisclosureLimits {
        max_amounts: budget.max_disclosed_amounts(),
        min_others: budget.guaranteed_other_payouts,
    };
    let payouts = owners
        .iter()
        .zip(amounts)
        .map(|((m, _), &sats)| Payout {
            recipient: m.recipient,
            sats,
        })
        .collect::<Vec<_>>();
    // One disposable funding transaction creates all the test locks.
    // Its change is at vout 0 and it is excluded from the split fees.
    let total = amounts.iter().sum::<u64>();
    ensure!(total.is_multiple_of(inputs as u64));
    let outputs = plan
        .refunds
        .iter()
        .zip(&owners)
        .map(|(&refund, (owner, _))| plan.funding(*owner, refund, total / inputs as u64))
        .collect::<Result<Vec<_>>>()?;
    let (tx, fee) = source.fund(&subsidy, &outputs, Sponsor::generate().destination())?;
    let height = node.height()? + 1;
    node.broadcast_and_mine(&tx, height, fee)?;
    let locks = (1..=inputs)
        .map(|vout| {
            Ok(Lock {
                coin: Coin::at(&tx, vout)?,
                height,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let point = locks[0].coin.point;
    let funding = Funding {
        locks,
        refund_blocks: EXPIRY,
        policy: Policy {
            confirmations: 1,
            claim_blocks: 3,
        },
    };
    let mut session = Session::prepare(plan, funding, payouts.clone())?;

    let strict = DisclosureLimits {
        max_amounts: terms.max_amounts - 1,
        ..terms
    };
    let key = &owners[0].1;
    let before = key.reopen()?.signing_state()?;
    assert!(session.approve(node, payouts[0], strict, key).is_err());
    assert_eq!(before, key.reopen()?.signing_state()?);
    let mut signed = 0;
    while !session.drafts[0].complete() {
        let previous = signed;
        for ((_, key), &payout) in owners.iter().zip(&payouts) {
            if let Some(share) = session.approve(node, payout, terms, key)? {
                signed += share.signatures.len();
                session.receive(&share)?;
            }
        }
        ensure!(signed > previous, "stopped before a complete root");
    }
    assert_eq!(signed, budget.signatures);
    for ((_, key), &payout) in owners.iter().zip(&payouts) {
        session.retain(node, payout, key)?;
    }
    drop(session);

    let paths = owners
        .iter()
        .zip(payouts)
        .map(|((_, key), payout)| Ticket::export(node, point, payout, key))
        .collect::<Result<Vec<_>>>()?;
    let selected = paths
        .iter()
        .map(|(id, bytes)| (*id, bytes.as_slice()))
        .collect::<Vec<_>>();
    for (item, quote) in selected.iter().zip(&budget.first) {
        let plan = ExitPlan::inspect(node, std::slice::from_ref(item))?;
        assert_eq!(plan.pending.len(), quote.transactions);
        assert_eq!(plan.unconfirmed_fee_sats, quote.fee_sats);
    }
    let all = ExitPlan::inspect(node, &selected)?;
    assert_eq!(all.pending.len(), budget.all_transactions);
    assert_eq!(all.unconfirmed_fee_sats, budget.all_fee_sats);
    let relayed = ExitPlan::relay(node, &selected)?;
    assert_eq!(relayed.in_mempool, budget.all_transactions);
    assert!(relayed.pending.is_empty());
    node.mine_empty(1)?;
    let block = node.block(height + 1)?;
    assert_eq!(block.txdata.len(), all.pending.len() + 1);
    for (tx, _) in &all.pending {
        assert!(block.txdata[1..].contains(tx));
    }
    let paid = ExitPlan::inspect(node, &selected)?;
    assert_eq!(paid.payouts.len(), amounts.len());
    assert!(
        paid.payouts
            .iter()
            .all(|(_, status)| matches!(status, Some(OutputState::Available { confirmations: 1 })))
    );
    assert_eq!(paid.unconfirmed_fee_sats, 0);
    println!(
        "{shape:?} {price:?} | {inputs} inputs | {signed} signatures | {} tx | {} vB | {} miner sats | {} anchor sats",
        all.pending.len(),
        all.unconfirmed_vbytes,
        all.unconfirmed_fee_sats,
        budget.anchor_sats
    );
    Ok(())
}
