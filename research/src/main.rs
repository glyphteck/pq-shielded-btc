use glyphteck_proof_research::{
    SignatureRound,
    funded::{Costs, RATE, Round, create, quote},
    independent,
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
        [cmd, file] if cmd == "signatures" => glyphteck_regtest::round::create(
            "signatures",
            std::path::Path::new(file),
            SignatureRound::create,
            SignatureRound::replay,
        ),
        [cmd, file] if cmd == "check-signatures" => {
            let round: SignatureRound = glyphteck_regtest::round::read(std::path::Path::new(file))?;
            round.replay()
        }
        [cmd, plan] if cmd == "quote" => {
            println!("{}", serde_json::to_string_pretty(&quote(plan)?)?);
            Ok(())
        }
        [cmd, plan] if cmd == "quote-independent" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&independent::quote(plan.as_ref())?)?
            );
            Ok(())
        }
        [cmd, file] if cmd == "replay" => replay(&Round::read(file)?),
        [cmd, plan, file] if cmd == "independent" => {
            independent::create(plan.as_ref(), file.as_ref())
        }
        [cmd, file] if cmd == "replay-independent" => independent::replay(file.as_ref()),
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
            "expected quote <plan.json>, quote-independent <plan.json>, replay <blocks.json>, create <plan.json> <blocks.json>, independent <plan.json> <blocks.json>, replay-independent <blocks.json>, scale <plan.json>, signatures <blocks.json>, check-signatures <blocks.json>, images or shrincsnet"
        ),
    }
}
