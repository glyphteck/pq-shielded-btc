use glyphteck_proof_research::{
    funded::{Costs, RATE, Round, create},
    program::Programs,
    shrincsnet,
};

fn report(label: &str, costs: &Costs) {
    println!(
        "{label}   {} signatures   {} proofs   {} proof bytes   {} vB   {} sats paid   {} sats at {RATE} sat/vB",
        costs.signatures,
        costs.proofs,
        costs.bytes,
        costs.vbytes,
        costs.fees,
        costs.vbytes * RATE
    );
}

fn replay(round: &Round) -> anyhow::Result<()> {
    let receipt = round.replay()?;
    println!("final block  {}", receipt.tip);
    println!("pool image   {}", hex::encode(receipt.pool_image));
    report("pool deposits", &receipt.deposits);
    report("pool spends without a public payout", &receipt.transfers);
    report("pool spends with a public payout", &receipt.withdrawals);
    report("independent owner spends", &receipt.collections);
    if receipt.split.proofs > 0 {
        println!("split image  {}", hex::encode(receipt.split_image));
        report("split funding through redemption", &receipt.split);
    }
    report("all confirmed transactions", &receipt.all);
    println!(
        "{} blocks   {} pool sats   {} funding change sats   {} collected sats",
        receipt.blocks, receipt.backing_sats, receipt.change_sats, receipt.collected_sats
    );
    Ok(())
}

fn main() -> anyhow::Result<()> {
    if glyphteck_delivery::mix::dispatch()? || glyphteck_proof_research::participant::dispatch()? {
        return Ok(());
    }
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [cmd] if cmd == "images" => Programs::print_ids(),
        [cmd] if cmd == "shrincsnet" => shrincsnet::read(),
        [cmd, file] if cmd == "replay" => replay(&Round::read(file)?),
        [cmd, plan, file] if cmd == "create" => glyphteck_regtest::round::create(
            "research",
            std::path::Path::new(file),
            |store| create(store, plan),
            replay,
        ),
        [cmd, plan] if cmd == "scale" => {
            let path = std::path::Path::new(plan);
            glyphteck_delivery::recovery::Store::run("scale", path, |store| {
                glyphteck_proof_research::scale::run(store, path)
            })
        }
        _ => anyhow::bail!(
            "expected replay <blocks.json>, create <plan.json> <blocks.json>, scale <plan.json>, images or shrincsnet"
        ),
    }
}
