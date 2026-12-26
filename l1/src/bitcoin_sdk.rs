//! Public SDK request schemas. Admission precedes wallet and provider access.
use crate::bitcoin_read::valid_hash;

pub enum Field {
    Text,
    Network,
    OperationId,
    InscriptionId,
    Sats(f64),
    FeeRate,
    Bytes,
    Outpoints,
}
impl Field {
    pub fn for_method(method: &str, key: &str) -> Option<Self> {
        let payment = method == "preparePayment";
        let transfer = method == "prepareInscriptionTransfer";
        let publish = method == "preparePublication";
        let spend = payment || transfer || publish;
        Some(match key {
            "name" if method == "createWallet" => Self::Text,
            "walletId" if method != "createWallet" => Self::Text,
            "network" if method != "createWallet" => Self::Network,
            "operationId" if spend => Self::OperationId,
            "feeRate" if spend => Self::FeeRate,
            "maxFeeSats" if spend => Self::Sats(1.),
            "amountSats" if payment => Self::Sats(1.),
            "destination" if payment || transfer => Self::Text,
            "outpoints" if payment || publish => Self::Outpoints,
            "feeOutpoints" if transfer => Self::Outpoints,
            "inscriptionId" if transfer => Self::InscriptionId,
            "postageSats" if publish => Self::Sats(330.),
            "contentType" | "recipientAddress" if publish => Self::Text,
            "bytes" if publish => Self::Bytes,
            _ => return None,
        })
    }
}
pub fn outpoint(s: &str) -> bool {
    s.split_once(':').is_some_and(|(h, i)| {
        valid_hash(h) && !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit())
    })
}
pub fn inscription_id(s: &str) -> bool {
    s.split_once('i').is_some_and(|(h, n)| {
        valid_hash(h)
            && (1..=10).contains(&n.len())
            && n.bytes().all(|b| b.is_ascii_digit())
            && (n == "0" || !n.starts_with('0'))
    })
}
