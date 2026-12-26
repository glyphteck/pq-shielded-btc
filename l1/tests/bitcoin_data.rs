use glyphteck_bitcoin::{
    bitcoin_data::{decode_hex, extract, Filters, Record},
    bitcoin_read::{inscription, Phase, Read, Selector},
};

const LEGACY: &[u8] = b"020000000101010101010101010101010101010101010101010101010101010101010101010000000000ffffffff010000000000000000046a0200ff00000000";
const TXID: &str = "bbaa2de67f5589ca358671cbae1ba59a155a288484d9069607773ecb1bfe7214";

#[test]
fn legacy_bytes_and_display_hash() {
    let wire = decode_hex(LEGACY).unwrap();
    let filters = Filters {
        ordinals: true,
        op_return: true,
        content_type: None,
    };
    let data = extract(&wire, false, &filters).unwrap();
    assert_eq!(data.id, TXID);
    assert_eq!(data.entries.len(), 1);
    let Record::OpReturn(op) = &data.entries[0].record else {
        panic!("expected op_return")
    };
    assert_eq!(op.chunks[0].as_slice(), [0, 255]);
}

#[test]
fn transaction_read_requires_the_requested_hash_and_last_identity() {
    let wire = decode_hex(LEGACY).unwrap();
    let mut read = Read::new(
        Selector::Tx(TXID.into()),
        "REGTEST".into(),
        Filters::ordinals(),
        false,
    )
    .unwrap();
    assert_eq!(read.phase, Phase::Identity);
    read.start();
    assert_eq!(read.phase, Phase::Transaction(TXID.into()));
    read.wire(&wire).unwrap();
    assert_eq!(read.phase, Phase::ConfirmIdentity);
    assert_eq!(
        read.confirm(false).unwrap_err().message(),
        "bitcoin data chain changed"
    );
    read.confirm(true).unwrap();
    assert_eq!(read.phase, Phase::Done);

    let mut replaced = Read::new(
        Selector::Tx("ab".repeat(32)),
        "REGTEST".into(),
        Filters::ordinals(),
        false,
    )
    .unwrap();
    replaced.start();
    assert_eq!(
        replaced.wire(&wire).unwrap_err().message(),
        "bitcoin data source hash changed"
    );
}

#[test]
fn canonical_inscription_index_preserves_the_full_unsigned_range() {
    for suffix in ["0", "1", "4294967295"] {
        assert!(inscription(&format!("{TXID}i{suffix}")).is_some());
    }
    for suffix in ["", "01", "+1", "4294967296", "1\n"] {
        assert!(inscription(&format!("{TXID}i{suffix}")).is_none());
    }
}
