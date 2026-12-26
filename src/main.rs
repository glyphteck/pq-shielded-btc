use pq_shielded_btc::{StockRound, create};

fn replay(round: &StockRound) -> anyhow::Result<()> {
    let receipt = round.replay()?;
    println!(
        "verified {} blocks | {} spends | {} vB | {} miner sats",
        round.blocks.len(),
        receipt.spends,
        receipt.vbytes,
        receipt.miner_sats
    );
    let settlement = &receipt.settlement;
    println!(
        "{} private transfers | {} withdrawals at {} | {} vB | {} miner sats | {} publisher sats",
        settlement.transfers,
        settlement.payouts.len(),
        settlement.height,
        settlement.vbytes,
        settlement.miner_sats,
        settlement.publisher_sats
    );
    println!(
        "{} proof bytes | {} published transcript bytes",
        settlement.proof_bytes, settlement.transcript_bytes
    );
    println!(
        "publisher collected {} sats net",
        receipt.publisher_net_sats
    );
    println!(
        "{} live outputs hold {} sats | {} reserve outputs | {} outstanding note sats",
        receipt.live_outputs, receipt.live_sats, receipt.backing_outputs, receipt.backing_sats
    );
    println!(
        "{} data outputs | {} commitments | note root {}",
        receipt.publications.len(),
        receipt.commitments,
        hex::encode(receipt.note_root)
    );
    println!("tip {}", receipt.tip);
    Ok(())
}

fn main() -> anyhow::Result<()> {
    if glyphteck_delivery::mix::dispatch()? || pq_shielded_btc::participant::dispatch()? {
        return Ok(());
    }
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [cmd, file] if cmd == "replay" => replay(&StockRound::read(file)?),
        [cmd, dir, file] if cmd == "create" => glyphteck_regtest::round::create(
            "clearing",
            std::path::Path::new(file),
            |store| create(store, dir),
            replay,
        ),
        _ => {
            anyhow::bail!("expected replay <blocks.json> or create <plan-directory> <blocks.json>")
        }
    }
}
