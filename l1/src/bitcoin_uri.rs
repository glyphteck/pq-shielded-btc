//! Payment request amounts are exact satoshis. The spending owner still
//! verifies the address checksum and network against the selected wallet.
use crate::{bitcoin_address::address_network, bitcoin_transaction::MAX_SATS};
use bitcoin::{Amount, Denomination};
use serde::Serialize;

#[derive(Serialize)]
pub struct Request {
    address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    amount: Option<String>,
}

fn strip_scheme(raw: &str) -> Option<&str> {
    raw.get(..8)?
        .eq_ignore_ascii_case("bitcoin:")
        .then(|| &raw[8..])
}

fn address(raw: &str) -> Option<String> {
    address_network(raw)?;
    Some(if raw.starts_with(['1', '3']) {
        raw.to_owned()
    } else {
        raw.to_ascii_lowercase()
    })
}

pub fn encode(raw: &str, sats: Option<&str>) -> Option<String> {
    let raw = raw.trim();
    let address = address(strip_scheme(raw).unwrap_or(raw).trim())?;
    let Some(sats) = sats else {
        // Uppercase Bech32 lets the renderer use QR alphanumeric mode.
        return Some(if address.starts_with(['1', '3']) {
            format!("bitcoin:{address}")
        } else {
            format!("BITCOIN:{}", address.to_ascii_uppercase())
        });
    };
    let n: u64 = sats.parse().ok()?;
    if n == 0 || n > MAX_SATS || n.to_string() != sats {
        return None;
    }
    let amount = Amount::from_sat(n).to_string_in(Denomination::Bitcoin);
    Some(format!("bitcoin:{address}?amount={amount}"))
}

pub fn read(raw: &str) -> Option<Request> {
    let raw = raw.trim();
    if raw.contains('#') {
        return None;
    }
    let body = strip_scheme(raw);
    let (dest, query) = match body {
        Some(uri) => uri.split_once('?').unwrap_or((uri, "")),
        None => (raw, ""),
    };
    let address = address(dest.trim())?;
    let mut amount = None;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        if key.starts_with("req-") {
            return None;
        }
        if key != "amount" {
            continue;
        }
        if amount.is_some() {
            return None;
        }
        let (whole, fraction) = match value.split_once('.') {
            Some((_, "")) => return None,
            Some(parts) => parts,
            None => (value.as_ref(), ""),
        };
        if !(1..=8).contains(&whole.len())
            || fraction.len() > 8
            || whole.len() > 1 && whole.starts_with('0')
        {
            return None;
        }
        if !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|d| d.is_ascii_digit())
        {
            return None;
        }
        let sats = Amount::from_str_in(&value, Denomination::Bitcoin)
            .ok()?
            .to_sat();
        if sats == 0 || sats > MAX_SATS {
            return None;
        }
        amount = Some(sats.to_string());
    }
    Some(Request { address, amount })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_in_both_directions() {
        let addr = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
        for sats in ["1", "6399", "100000000", "2100000000000000"] {
            let uri = encode(addr, Some(sats)).unwrap();
            let request = read(&uri).unwrap();
            assert_eq!(request.address, addr);
            assert_eq!(request.amount.as_deref(), Some(sats));
        }
        for q in [
            "amount=0",
            "amount=01",
            "amount=1.",
            "amount=0.000000001",
            "amount=21000000.00000001",
            "%72eq-x=1",
            "amount=1&%61mount=2",
            "amount=1#2",
        ] {
            assert!(read(&format!("bitcoin:{addr}?{q}")).is_none());
        }
        assert!(read(&format!("{addr}?amount=1")).is_none());
    }
}
