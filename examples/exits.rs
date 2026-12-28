//! Price every supported payout layout for a fixed roster size and refund
//! delay. No node, funding, private payment proofs or bitcoin signatures.
use anyhow::{Result, bail, ensure};
use bitcoin::secp256k1::{Secp256k1, rand::thread_rng};
use pq_shielded_btc::channel::fanout::{
    Budget, DisclosureLimits, Member, Plan, Refund, RootFee, Shape,
};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize)]
struct Choice {
    shape: Shape,
    root_fee: RootFee,
    split_miner_sats: u64,
    anchor_sats: u64,
    all_sats: u64,
    all_transactions: usize,
    signatures: usize,
    highest_first_sats: u64,
    most_first_transactions: usize,
    most_public_payouts: usize,
    max_disclosed_amounts: usize,
    guaranteed_other_payouts: usize,
    visible_partitions: BTreeSet<Vec<usize>>,
    within_limits: bool,
}

impl Choice {
    fn measure(root_fee: RootFee, budget: Budget, limits: DisclosureLimits) -> Self {
        let mut row = Self {
            shape: budget.shape,
            root_fee,
            split_miner_sats: budget.all_fee_sats,
            anchor_sats: budget.anchor_sats,
            all_sats: budget.all_fee_sats + budget.anchor_sats,
            all_transactions: budget.all_transactions,
            signatures: budget.signatures,
            highest_first_sats: 0,
            most_first_transactions: 0,
            most_public_payouts: 0,
            max_disclosed_amounts: budget.max_disclosed_amounts(),
            guaranteed_other_payouts: budget.guaranteed_other_payouts,
            visible_partitions: BTreeSet::new(),
            within_limits: budget.meets_limits(limits),
        };
        for first in budget.first {
            row.highest_first_sats = row
                .highest_first_sats
                .max(first.fee_sats + budget.anchor_sats);
            row.most_first_transactions = row.most_first_transactions.max(first.transactions);
            let public = first.public_payouts();
            row.most_public_payouts = row.most_public_payouts.max(public);
            row.visible_partitions.insert(first.visible_partition);
        }
        row
    }
}

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [count, funders, delay, max, min] = args.as_slice() else {
        bail!(
            "expected <recipients> <funders> <refund delay in blocks> <maximum amounts disclosed on any first path> <minimum other equal payouts>"
        )
    };
    let count = count.parse::<usize>()?;
    let funders = funders.parse::<usize>()?;
    ensure!((1..=count).contains(&funders), "invalid funder count");
    let delay = delay.parse::<u16>()?;
    let max_amounts = max.parse::<usize>()?;
    let min_others = min.parse::<usize>()?;
    ensure!(
        (2..=16).contains(&count)
            && delay > 0
            && (1..=count).contains(&max_amounts)
            && min_others < count,
        "invalid split limits"
    );
    // Only script lengths matter. Use fresh, disposable public keys and
    // arbitrary distinct script hashes. Never print a funding destination.
    let secp = Secp256k1::new();
    let key = || secp.generate_keypair(&mut thread_rng()).1;
    let members = (1..=count)
        .map(|n| Member {
            cosigner: key(),
            recipient: [n as u8; 32],
        })
        .collect::<Vec<_>>();
    let refunds = (1..=funders)
        .map(|n| Refund {
            key: key(),
            recovery: [(count + n) as u8; 32],
        })
        .collect::<Vec<_>>();
    let choices = Shape::layouts(count)
        .flat_map(|shape| [RootFee::Fixed, RootFee::Anchor].map(|fee| (shape, fee)))
        .map(|(shape, fee)| -> Result<_> {
            let plan = Plan::new(shape, members.clone(), refunds.clone(), delay, fee)?;
            Ok(Choice::measure(
                fee,
                plan.budget(),
                DisclosureLimits {
                    max_amounts,
                    min_others,
                },
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let cheapest = |fee: RootFee| {
        choices
            .iter()
            .filter(|c| c.within_limits && c.root_fee == fee)
            .min_by_key(|c| (c.all_sats, c.highest_first_sats, c.most_first_transactions))
            .map(|c| c.shape)
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "scope": "split fees and any fee anchor, before optional sponsor contribution",
            "recipients": count,
            "funders": funders,
            "refund_blocks": delay,
            "first_amount_limit": max_amounts,
            "minimum_other_payouts": min_others,
            "max_disclosed_amounts_unit": "individual amounts visible or implied by the layout and fees after one path, excluding outside information",
            "visible_partitions_unit": "beneficiaries per remaining payout or group output after one path, assuming the graph is known",
            "lowest_total_within_limits": { "fixed": cheapest(RootFee::Fixed), "anchor": cheapest(RootFee::Anchor) },
            "guaranteed_other_payouts_unit": "other equal amounts in the same payout transaction, conditional on a compatible close",
            "choices": choices,
        }))?
    );
    Ok(())
}
