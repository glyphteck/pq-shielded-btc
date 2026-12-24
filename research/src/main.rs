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
    println!("split image  {}", hex::encode(receipt.split_image));
    report("four pool deposits", &receipt.deposits);
    report("four pool payments", &receipt.four);
    report("forwarded payment", &receipt.forward);
    report("recovered withdrawal", &receipt.withdrawal);
    report("four owner spends", &receipt.collections);
    report("split funding through redemption", &receipt.split);
    report("all confirmed transactions", &receipt.all);
    println!(
        "{} blocks   {} pool sats   {} funding change sats   {} collected sats   four independent owner spends",
        receipt.blocks, receipt.backing_sats, receipt.change_sats, receipt.collected_sats
    );
    Ok(())
}

fn main() -> anyhow::Result<()> {
    if glyphteck_delivery::mix::dispatch()? || glyphteck_proof_research::participant::dispatch()? {
        return Ok(());
    }
    if std::env::args_os().skip(1).eq(["scale"]) {
        return glyphteck_delivery::recovery::Store::run(
            "scale",
            std::path::Path::new("scale"),
            glyphteck_proof_research::scale::run,
        );
    }
    if std::env::args_os().skip(1).eq(["images"]) {
        return Programs::print_ids();
    }
    if std::env::args_os().skip(1).eq(["shrincsnet"]) {
        return shrincsnet::read();
    }
    glyphteck_regtest::round::run("research", create, replay)
}
