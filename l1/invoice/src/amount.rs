//! Amount rules shared with the stock settlement and its one-output sweep.
use bitcoin::{
    absolute::LockTime, hashes::Hash, transaction::Version, Amount, ScriptBuf, Transaction, TxIn,
    TxOut, WScriptHash,
};

pub const RATE: u64 = 2;
// One level-85 tag witness, excluding the transaction's marker and flag.
const WITNESS_BYTES: usize = 3929;

pub fn pay(destination: [u8; 32], sats: u64) -> TxOut {
    TxOut {
        value: Amount::from_sat(sats),
        script_pubkey: ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array(destination)),
    }
}

/// Split the worst-case fee evenly across the contributors.
pub fn fee_share(count: usize, outputs: &[TxOut]) -> u64 {
    assert!(count > 0, "expected a funding input");
    let skeleton = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default(); count],
        output: outputs.to_vec(),
    };
    let weight = 4 * skeleton.base_size() + 2 + WITNESS_BYTES * count;
    (RATE * weight.div_ceil(4) as u64).div_ceil(count as u64)
}

pub fn collection_fee() -> u64 {
    fee_share(1, &[pay([0; 32], 0)])
}

fn dust() -> u64 {
    pay([0; 32], 0).script_pubkey.minimal_non_dust().to_sat()
}

pub fn check_collection(sats: u64) -> Result<(), &'static str> {
    if sats < collection_fee() + dust() {
        return Err("withdrawal too small to collect");
    }
    Ok(())
}

pub fn invoice_total(payments: &[u64], limit: usize) -> Result<u64, &'static str> {
    if !(1..=limit).contains(&payments.len()) {
        return Err("wrong invoice length");
    }
    let mut total = 0u64;
    for &sats in payments {
        if sats == 0 {
            return Err("empty payment");
        }
        total = total.checked_add(sats).ok_or("payment overflow")?;
    }
    if total > Amount::MAX_MONEY.to_sat() {
        return Err("invoice exceeds money range");
    }
    check_collection(total)?;
    Ok(total)
}

/// A channel must also be able to close on its very first increment.
pub fn channel_total(payments: &[u64], limit: usize) -> Result<u64, &'static str> {
    let total = invoice_total(payments, limit)?;
    if payments[0] < dust() {
        return Err("first claim below dust");
    }
    Ok(total)
}
