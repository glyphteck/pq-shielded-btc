use glyphteck_bitcoin::{
    bitcoin_address::{destination, receive},
    bitcoin_inventory_rule,
    bitcoin_keys::DirectKeys,
    bitcoin_transaction::hex,
    bitcoin_uri,
};
use serde_json::json;

#[test]
fn bip86_receive_and_change_match_the_published_addresses() {
    // https://bips.dev/86/#test-vectors, "abandon" x 11 followed by "about".
    let keys =
        DirectKeys::from_entropy(&[0; 16], "MAINNET", glyphteck_bitcoin::DEFAULT_APPLICATION)
            .unwrap();
    for (branch, index, expected) in [
        (
            0,
            0,
            "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
        ),
        (
            0,
            1,
            "bc1p4qhjn9zdvkux4e44uhx8tc55attvtyu358kutcqkudyccelu0was9fqzwh",
        ),
        (
            1,
            0,
            "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7",
        ),
    ] {
        let key = keys.address_pk(branch, index).unwrap();
        let result = receive("MAINNET", &json!(hex(&key))).unwrap();
        assert_eq!(result["address"], expected);
        let decoded = destination("MAINNET", expected).unwrap();
        assert_eq!(result["script"], decoded.script);
        assert!(destination("REGTEST", expected).is_err());
        let uri = bitcoin_uri::encode(expected, Some("1")).unwrap();
        assert_eq!(uri, format!("bitcoin:{expected}?amount=0.00000001"));
        assert_eq!(
            json!(bitcoin_uri::read(&uri).unwrap()),
            json!({"address":expected, "amount":"1"})
        );
    }
}

#[test]
fn application_scopes_publication_keys_and_preserves_standard_addresses() {
    let open = |app| DirectKeys::from_entropy(&[0; 16], "REGTEST", app);
    let first = open("example").unwrap();
    let other = open("other").unwrap();
    let id = "12".repeat(16);
    let publication = first.reveal_pk(&id).unwrap();
    assert_eq!(
        first.address_pk(0, 0).unwrap(),
        other.address_pk(0, 0).unwrap()
    );
    assert_eq!(
        publication,
        open("example").unwrap().reveal_pk(&id).unwrap()
    );
    assert_ne!(publication, other.reveal_pk(&id).unwrap());
    assert!(open("").is_none());
}

#[test]
fn core_amounts_round_trip_as_exact_satoshis() {
    for (btc, sats) in [
        (0.0, 0_u64),
        (0.00000001, 1),
        (32768.00000001, 3_276_800_000_001),
        (20_999_999.99999999, 2_099_999_999_999_999),
        (21_000_000.0, 2_100_000_000_000_000),
    ] {
        assert_eq!(
            bitcoin_inventory_rule("coreAmount", json!({"value":btc})).unwrap(),
            sats
        );
    }
    for value in [
        json!(-0.00000001),
        json!(0.0000000100001),
        json!(21_000_000.00000001),
        json!("1"),
        json!(null),
    ] {
        assert!(bitcoin_inventory_rule("coreAmount", json!({"value":value})).is_err());
    }
}
