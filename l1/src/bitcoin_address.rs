//! A reviewed address and its script must come from the same network-checked decode.
use crate::{
    bitcoin_data::decode_hex,
    bitcoin_read::{Failure, Result},
    bitcoin_transaction::{bytes, hex, output_key, require},
};
use bitcoin::{Address, AddressType, Network, ScriptBuf};
use serde_json::{json, Value};
use std::str::FromStr;

/// Classify a scanned address before a wallet is selected. Always use
/// `destination` to verify the network and checksum for a payment.
pub fn address_network(address: &str) -> Option<&'static str> {
    let address = address.trim();
    let lower = address.to_ascii_lowercase();
    for (prefix, network) in [("bcrt1", "REGTEST"), ("bc1", "MAINNET")] {
        if let Some(body) = lower.strip_prefix(prefix) {
            if (39..=87).contains(&body.len())
                && body
                    .bytes()
                    .all(|c| b"023456789acdefghjklmnpqrstuvwxyz".contains(&c))
            {
                return Some(network);
            }
        }
    }
    (address.starts_with(['1', '3'])
        && (26..=35).contains(&address.len())
        && address
            .bytes()
            .all(|c| b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".contains(&c)))
    .then_some("MAINNET")
}

fn network(name: &str) -> Result<Network> {
    match name {
        "MAINNET" => Ok(Network::Bitcoin),
        "REGTEST" => Ok(Network::Regtest),
        _ => Err(Failure::new("unsupported bitcoin wallet network")),
    }
}

pub fn valid_key(pk: &str) -> bool {
    decode_hex(pk.as_bytes()).is_ok_and(|key| k256::PublicKey::from_sec1_bytes(&key).is_ok())
}

pub fn receive(net: &str, pk: &Value) -> Result<Value> {
    let key = bytes(pk, 33, "invalid bitcoin wallet public key")?;
    require(
        key.len() == 33 && matches!(key[0], 2 | 3),
        "invalid bitcoin wallet public key",
    )?;
    let (_, script) = output_key(&key[1..], &[])?;
    Ok(json!({"script": script, "address": encode(net, &script)?}))
}

pub fn encode(net: &str, script: &str) -> Result<String> {
    let invalid = || Failure::new("invalid bitcoin address script");
    let script = ScriptBuf::from_hex(script).map_err(|_| invalid())?;
    Address::from_script(&script, network(net)?)
        .map(|address| address.to_string())
        .map_err(|_| invalid())
}

pub fn output(net: &str, key: &Value) -> Result<Value> {
    let key = bytes(key, 32, "invalid bitcoin output key")?;
    require(key.len() == 32, "invalid bitcoin output key")?;
    let script = format!("5120{}", hex(&key));
    Ok(json!({"script":script, "address":encode(net, &script)?}))
}

#[derive(serde::Serialize)]
pub struct Destination {
    pub kind: &'static str,
    pub address: String,
    pub script: String,
}

fn checked(raw: &str, networks: &[Network]) -> Result<(Address, &'static str)> {
    let parsed =
        Address::from_str(raw).map_err(|_| Failure::new("invalid bitcoin payment address"))?;
    let address = networks
        .iter()
        .find_map(|net| parsed.clone().require_network(*net).ok())
        .ok_or_else(|| Failure::new("bitcoin payment address belongs to a different network"))?;
    let kind = match address.address_type() {
        Some(AddressType::P2pkh) => "pkh",
        Some(AddressType::P2sh) => "sh",
        Some(AddressType::P2wpkh) => "wpkh",
        Some(AddressType::P2wsh) => "wsh",
        Some(AddressType::P2tr) => "tr",
        _ => return Err(Failure::new("unsupported bitcoin payment destination")),
    };
    Ok((address, kind))
}

/// A quote can ask for the script's dust floor before selecting a wallet.
/// Spending must still use `destination` with the selected network.
pub fn minimum_amount(raw: &str) -> Result<u64> {
    let (_, kind) = checked(raw.trim(), &[Network::Bitcoin, Network::Regtest])?;
    crate::bitcoin_discovery::dust_minimum(kind)
}

pub fn destination(net: &str, raw: &str) -> Result<Destination> {
    let (address, kind) = checked(raw, &[network(net)?])?;
    Ok(Destination {
        kind,
        script: hex(address.script_pubkey().as_bytes()),
        address: address.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_use_the_same_checked_standard_script_as_payment_review() {
        for script in [
            format!("76a914{}88ac", "11".repeat(20)),
            format!("a914{}87", "22".repeat(20)),
            format!("0014{}", "33".repeat(20)),
            format!("0020{}", "44".repeat(32)),
            format!("5120{}", "55".repeat(32)),
        ] {
            for net in ["MAINNET", "REGTEST"] {
                let raw = encode(net, &script).unwrap();
                let dest = destination(net, &raw).unwrap();
                assert_eq!(dest.script, script);
                assert_eq!(
                    minimum_amount(&raw).unwrap(),
                    crate::bitcoin_discovery::dust_minimum(dest.kind).unwrap()
                );
            }
        }
        assert!(minimum_amount("").is_err());
        assert!(minimum_amount(&format!("bcrt1p{}", "q".repeat(58))).is_err());
    }

    #[test]
    fn checked_script_round_trip_preserves_network_and_rejects_corruption() {
        let script = "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c";
        let address = encode("MAINNET", script).unwrap();
        let decoded = destination("MAINNET", &address.to_uppercase()).unwrap();
        assert_eq!(decoded.address, address);
        assert_eq!(decoded.script, script);
        assert_eq!(decoded.kind, "tr");
        assert!(destination("REGTEST", &address).is_err());
        assert!(destination("MAINNET", &(address + "q")).is_err());
        assert!(encode("TESTNET", script).is_err());
    }
}
