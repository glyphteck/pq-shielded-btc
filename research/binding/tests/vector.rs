//! Interoperability vector computed independently from the wire description in PROTOCOL.md.
use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, absolute,
    hashes::{Hash as _, sha256},
    hex::DisplayHex,
    transaction::Version,
};
use glyphteck_binding::{Context, lock};

#[test]
fn one_proof_covers_every_native_input_in_transaction_order() {
    let image = [0x11; 32];
    let state = [0x22; 32];
    let program = lock(image, state);
    assert_eq!(
        program.to_lower_hex_string(),
        "532040553797c7342acaf28371c760c36cf1523cde22d9bd52190d1fa2ede1240af0"
    );
    let coin = |sats, script| TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::from_bytes(script),
    };
    let input = |start: u8, vout, sequence| TxIn {
        previous_output: OutPoint::new(
            Txid::from_byte_array(std::array::from_fn(|i| start + i as u8)),
            vout,
        ),
        sequence,
        ..TxIn::default()
    };
    let first = [0x33; 32];
    let funding = [&[0, 32][..], &first].concat();
    let payout = [&[0, 32][..], &[0x44; 32]].concat();
    let mut spent = [coin(10_000, funding.clone()), coin(20_000, program)];
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: absolute::LockTime::from_consensus(101),
        input: vec![
            input(0, 3, Sequence::MAX),
            input(32, 7, Sequence::ENABLE_LOCKTIME_NO_RBF),
        ],
        output: vec![coin(22_000, funding), coin(7_000, payout)],
    };
    let ctx = Context::from_spend(&tx, &spent, image, &state, b"abc").unwrap();
    assert_eq!(ctx.inputs[0].state, None);
    assert_eq!(ctx.inputs[1].state, Some(state));
    let journal = ctx.journal();
    assert_eq!(journal.len(), 400);
    assert_eq!(
        sha256::Hash::hash(&journal).to_string(),
        "322cc0ea2fc30c020c017f646391697a582862bedea97dc0cd78f62140dab397"
    );

    spent[0] = coin(10_000, lock(image, first));
    tx.output[0] = coin(22_000, lock(image, first));
    let both = [first, state].concat();
    let ctx = Context::from_spend(&tx, &spent, image, &both, b"abc").unwrap();
    assert_eq!(ctx.inputs[0].state, Some(first));
    assert_eq!(ctx.inputs[1].state, Some(state));
    let journal = ctx.journal();
    assert_eq!(journal.len(), 432);
    assert_eq!(
        sha256::Hash::hash(&journal).to_string(),
        "0eb4460fceb209e80c2bd8e1abebe94c0e50195dbc98567b3e7b5024bfbe9e75"
    );
    for other in [
        Vec::new(),
        first.to_vec(),
        both[..both.len() - 1].to_vec(),
        [both.as_slice(), &[0]].concat(),
        [state, first].concat(),
        [first, state, first].concat(),
    ] {
        assert!(Context::from_spend(&tx, &spent, image, &other, b"abc").is_none());
    }
    spent[0] = coin(10_000, lock([0x99; 32], first));
    assert!(Context::from_spend(&tx, &spent, image, &both, b"abc").is_none());
}
