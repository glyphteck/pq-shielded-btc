mod index_cli;
use anyhow::Context;
use pq_shielded_btc::{StockRound, create, quote, signet};
use std::path::Path;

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
        "{} private spends | {} withdrawals at {} | {} vB | {} miner sats | {} publisher sats",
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
    let groups = &settlement.groups;
    println!(
        "matching public events | deposits {:?} | transfers per window {:?} | withdrawals {:?}",
        groups.deposits, groups.transfers, groups.withdrawals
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
    let arg = |word: &std::ffi::OsString| {
        word.to_str()
            .map(str::to_string)
            .context("invalid argument")
    };
    match args.as_slice() {
        [cmd, role] if cmd == "invoice-regtest" => {
            pq_shielded_btc::channel::serve_invoice(&arg(role)?)
        }
        [cmd, plan] if cmd == "quote-inbox" => {
            let quote = pq_shielded_btc::inbox::quote(Path::new(plan))?;
            println!("{}", serde_json::to_string_pretty(&quote)?);
            Ok(())
        }
        [cmd, plan] if cmd == "quote-offline" => {
            let quote = pq_shielded_btc::channel::quote_offline(Path::new(plan))?;
            println!("{}", serde_json::to_string_pretty(&quote)?);
            Ok(())
        }
        [cmd, plan, file] if cmd == "inbox" => {
            pq_shielded_btc::inbox::create(Path::new(plan), Path::new(file))
        }
        [cmd, file] if cmd == "replay-inbox" => pq_shielded_btc::inbox::replay(Path::new(file)),
        [cmd, plan, file] if cmd == "offline" => {
            pq_shielded_btc::channel::create_offline(Path::new(plan), Path::new(file))
        }
        [cmd, file] if cmd == "replay-offline" => {
            pq_shielded_btc::channel::replay_offline(Path::new(file))
        }
        [net, cmd, plan, file] if net == "signet" && cmd == "invoices" => {
            signet::invoices(Path::new(plan), Path::new(file))
        }
        [net, cmd, plan, file, history, out, limit] if net == "signet" && cmd == "settle" => {
            signet::settle(
                Path::new(plan),
                Path::new(file),
                Path::new(history),
                Path::new(out),
                arg(limit)?.parse()?,
            )
        }
        [net, cmd, file, slot, out] if net == "signet" && cmd == "recover" => {
            signet::recover(Path::new(file), arg(slot)?.parse()?, Path::new(out))
        }
        [net, cmd, file, slot, history, number] if net == "signet" && cmd == "probe" => {
            let result = signet::probe(
                Path::new(file),
                arg(slot)?.parse()?,
                Path::new(history),
                arg(number)?.parse()?,
            )?;
            println!("{}", serde_json::to_string_pretty(&result)?);
            Ok(())
        }
        [net, cmd, file, slot, number, agreement] if net == "signet" && cmd == "select" => {
            signet::select(
                Path::new(file),
                arg(slot)?.parse()?,
                arg(number)?.parse()?,
                &arg(agreement)?,
            )
        }
        [net, cmd, file, slot] if net == "signet" && cmd == "prepared" => {
            let approval = signet::prepared(Path::new(file), arg(slot)?.parse()?)?;
            println!("{}", serde_json::to_string_pretty(&approval)?);
            Ok(())
        }
        [net, cmd, file, slot, history, agreement] if net == "signet" && cmd == "authorize" => {
            signet::authorize(
                Path::new(file),
                arg(slot)?.parse()?,
                Path::new(history),
                &arg(agreement)?,
            )
        }
        [net, cmd, file, slot, out] if net == "signet" && cmd == "contribution" => {
            signet::contribution(Path::new(file), arg(slot)?.parse()?, Path::new(out))
        }
        [net, cmd, file, slot, history, out] if net == "signet" && cmd == "observe" => {
            signet::observe(
                Path::new(file),
                arg(slot)?.parse()?,
                Path::new(history),
                Path::new(out),
            )
        }
        [net, cmd, file, slot, history, out, peers @ ..]
            if net == "signet" && cmd == "assemble" =>
        {
            let others = peers.iter().map(Path::new).collect::<Vec<_>>();
            signet::assemble(
                Path::new(file),
                arg(slot)?.parse()?,
                Path::new(history),
                Path::new(out),
                &others,
            )
        }
        [net, cmd, package, history] if net == "signet" && cmd == "status" => {
            let status = signet::status(Path::new(package), Path::new(history))?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        [net, cmd, package, history, out] if net == "signet" && cmd == "resume" => {
            signet::resume(Path::new(package), Path::new(history), Path::new(out))
        }
        [net, cmd, file, slot, history, to, out, limit] if net == "signet" && cmd == "reclaim" => {
            signet::reclaim(
                Path::new(file),
                arg(slot)?.parse()?,
                Path::new(history),
                &arg(to)?,
                Path::new(out),
                arg(limit)?.parse()?,
            )
        }
        [net, cmd, file, slot, history, count] if net == "signet" && cmd == "pending" => {
            let review = signet::pending(
                Path::new(file),
                arg(slot)?.parse()?,
                Path::new(history),
                arg(count)?.parse()?,
            )?;
            println!("{}", serde_json::to_string_pretty(&review)?);
            Ok(())
        }
        [net, cmd, file, slot, history, id] if net == "signet" && cmd == "payouts" => {
            let coins = signet::payouts(
                Path::new(file),
                arg(slot)?.parse()?,
                Path::new(history),
                arg(id)?.parse()?,
            )?;
            println!("{}", serde_json::to_string_pretty(&coins)?);
            Ok(())
        }
        [net, cmd, file, slot, history, id, vout, to, out, depth]
            if net == "signet" && cmd == "sweep" =>
        {
            let collector = signet::Collector::Payee {
                wallet: arg(slot)?.parse()?,
                vout: arg(vout)?.parse()?,
            };
            signet::sweep(
                Path::new(file),
                collector,
                Path::new(history),
                arg(id)?.parse()?,
                &arg(to)?,
                Path::new(out),
                arg(depth)?.parse()?,
            )
        }
        [net, cmd, file, slot, history, id, to, out, depth] if net == "signet" && cmd == "fees" => {
            let collector = signet::Collector::Publisher(arg(slot)?.parse()?);
            signet::sweep(
                Path::new(file),
                collector,
                Path::new(history),
                arg(id)?.parse()?,
                &arg(to)?,
                Path::new(out),
                arg(depth)?.parse()?,
            )
        }
        [cmd, rest @ ..] if cmd == "index" => index_cli::run(rest),
        [cmd, dir] if cmd == "quote" => {
            println!("{}", serde_json::to_string_pretty(&quote(dir)?)?);
            Ok(())
        }
        [cmd, dir] if cmd == "alternatives" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&pq_shielded_btc::alternatives(dir)?)?
            );
            Ok(())
        }
        [cmd, file] if cmd == "replay" => replay(&StockRound::read(file)?),
        [cmd, dir, file, limit] if cmd == "create" => glyphteck_regtest::round::create(
            "clearing",
            std::path::Path::new(file),
            |store| create(store, dir, arg(limit)?.parse()?),
            replay,
        ),
        _ => {
            anyhow::bail!(
                "expected signet, index, invoice-regtest <payer|payee>, quote <plan-directory>, alternatives <plan-directory>, quote-offline <plan.json>, offline <plan.json> <file>, replay-offline <file>, quote-inbox <plan.json>, inbox <plan.json> <file>, replay-inbox <file>, replay <blocks.json> or create <plan-directory> <blocks.json> <max-new-drafts>"
            )
        }
    }
}
