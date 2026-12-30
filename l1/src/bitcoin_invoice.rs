//! Read the exact terms from an authenticated, private regtest attachment.
//! This checks an invoice. It does not prove delivery, ownership or payment.
use crate::{
    bitcoin_read::{Failure, Result},
    bitcoin_transaction::hex,
};
pub use glyphteck_invoice::MAX_INVOICE_BYTES;
use serde::{Deserialize, Serialize};

/// Pin the issuer and id to the authenticated attachment. Bound the raw
/// invoice to MAX_INVOICE_BYTES before converting it to lowercase hex.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub network: String,
    pub issuer: String,
    pub invoice_id: String,
    pub invoice: String,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Review {
    pub network: &'static str,
    pub issuer: String,
    pub invoice_id: String,
    pub payments_sats: Vec<u64>,
    pub total_sats: u64,
    pub payout_script: String,
}

/// The host authenticates the peer and the exact message before calling this.
/// The invoice carries a public delivery key. Possession remains unproven.
pub fn review(request: &Request) -> Result<Review> {
    if request.network != "REGTEST" {
        return Err(Failure::new("expected a regtest invoice"));
    }
    let (invoice, total_sats) =
        glyphteck_invoice::read(&request.issuer, &request.invoice_id, &request.invoice)
            .map_err(Failure::new)?;
    let payout = glyphteck_invoice::pay(invoice.payout, total_sats);
    Ok(Review {
        network: "REGTEST",
        issuer: request.issuer.clone(),
        invoice_id: request.invoice_id.clone(),
        payments_sats: invoice.payments,
        total_sats,
        payout_script: hex(payout.script_pubkey.as_bytes()),
    })
}
