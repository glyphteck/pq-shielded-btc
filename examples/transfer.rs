//! One private note transfer with disposable wallets. No node or settlement.
//! Usage: cargo run --release --locked --example transfer -- DEPOSIT_SATS PAYMENT_SATS
use anyhow::{Context, Result, ensure};
use bitcoin::{Amount, OutPoint};
use pq_shielded_btc::{
    ledger::{Envelope, Ledger, VerifierSchedule},
    single::SingleVerifier,
    wallet::Wallet,
};
use std::time::Instant;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(deposit), Some(payment), None) = (args.next(), args.next(), args.next()) else {
        anyhow::bail!("expected two test amounts in sats: deposit and payment");
    };
    let deposit: u64 = deposit.parse().context("invalid deposit")?;
    let payment: u64 = payment.parse().context("invalid payment")?;
    ensure!(
        0 < payment && payment < deposit && deposit <= Amount::MAX_MONEY.to_sat(),
        "use positive amounts within the bitcoin supply and leave change"
    );

    let sender = Wallet::new();
    let receiver = Wallet::new();
    let mut rules = VerifierSchedule::new();
    rules.register_single(SingleVerifier::Sha256V2, 0, None)?;
    // A synthetic outpoint identifies this ledger. No bitcoin is deposited.
    let mut ledger = Ledger::open(OutPoint::null(), sender.deposit(deposit)?, rules)?;
    let orders = [(receiver.delivery(None), payment)];
    let started = Instant::now();
    let transfer = sender.pay(&ledger, &orders)?;
    let payment_time = started.elapsed();
    let wire = transfer.encode()?;

    // A reader uses the public envelope without access to either wallet.
    let envelope = Envelope::decode(&wire)?;
    let Envelope::SingleSpend { proof, .. } = &envelope else {
        anyhow::bail!("expected a single payment proof");
    };
    ledger.apply_at(1, &envelope)?;
    ensure!(
        ledger.apply_at(1, &envelope).is_err(),
        "payment accepted twice"
    );
    ensure!(ledger.spent_count() == 1 && ledger.balance() == deposit);

    // Each wallet recovers its own unspent notes from the verified ledger.
    ensure!(receiver.scan(&ledger)?.balance()? == payment);
    ensure!(sender.scan(&ledger)?.balance()? == deposit - payment);
    println!("verified one transfer, recipient, change and duplicate rejection");
    println!("{} proof bytes, {} envelope bytes", proof.len(), wire.len());
    println!("{:.3} ms in Wallet::pay", payment_time.as_secs_f64() * 1000.0);
    Ok(())
}
