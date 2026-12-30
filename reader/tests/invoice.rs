//! The reader workspace already links both sides of this boundary. Keep the
//! stock writer out of the portable wallet and exercise their real interface.
use anyhow::{Context, Result};
use glyphteck_bitcoin::{
    bitcoin_inventory_rule,
    bitcoin_invoice::{Request, review},
};
use pq_shielded_btc::{
    channel::OfflineInvoice,
    memo::{local::encode, recovery::Backup},
    wallet::Wallet,
};
use serde_json::{Value, json};

#[test]
fn stock_invoice_and_inventory_rule_agree_on_the_reviewed_terms() -> Result<()> {
    let payments = [150_000, 250_000];
    let payout = [43; 32];
    let issuer = Backup::new(&[42; 32])?;
    let issued = OfflineInvoice::new(&Wallet::new(), &issuer, payout, &payments)?;
    // The issuing side supplies the pins separately from the wire bytes.
    let seller = serde_json::to_value(&issued)?;
    let pin = seller["payee"].as_str().context("missing issuer")?;
    let request = Request {
        network: "REGTEST".to_owned(),
        issuer: pin.to_owned(),
        invoice_id: hex::encode(issued.id()?),
        invoice: hex::encode(encode(&issued)?),
    };
    let wire = serde_json::to_value(&request)?;
    let restored: Request = serde_json::from_value(wire.clone())?;
    let expected = json!({
        "network": "REGTEST",
        "issuer": pin,
        "invoiceId": hex::encode(issued.id()?),
        "paymentsSats": payments,
        "totalSats": 400_000,
        "payoutScript": format!("0020{}", hex::encode(payout)),
    });
    let inspect = |input| bitcoin_inventory_rule("shieldedInvoice", input);
    assert_eq!(serde_json::to_value(review(&restored)?)?, expected);
    assert_eq!(inspect(wire.clone())?, expected);
    for (field, value) in [
        ("network", json!("MAINNET")),
        ("network", json!("regtest")),
        ("issuer", json!("00".repeat(33))),
        ("invoiceId", json!("00".repeat(32))),
        ("invoice", Value::Null),
        ("paymentsSats", json!(payments)),
        ("reviewId", json!("00".repeat(32))),
    ] {
        let mut changed = wire.clone();
        changed[field] = value;
        assert!(inspect(changed).is_err());
    }
    assert!(inspect(json!(["REGTEST", pin, request.invoice_id, request.invoice])).is_err());
    Ok(())
}
