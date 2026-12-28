//! Full histories that can be checked without reproducing any secrets.
use anyhow::{Context, Result, ensure};
use bitcoin::{Block, Transaction};

/// Return independent spends in payout order. Miners choose transaction
/// order, and service collections can share the same block.
pub(crate) fn collections(blocks: &[Block]) -> Result<(&Transaction, Vec<&Transaction>)> {
    let mut payments = blocks.iter().flat_map(|block| block.txdata.iter().skip(1));
    let settlement = payments
        .find(|tx| {
            tx.output
                .last()
                .is_some_and(|o| o.script_pubkey.as_bytes().starts_with(b"\x6a\x25gsn2\x02"))
        })
        .context("missing payout transaction")?;
    let id = settlement.compute_txid();
    let mut spends = vec![None; settlement.output.len() - 1];
    ensure!(!spends.is_empty(), "no payouts");
    for tx in payments {
        let [input] = tx.input.as_slice() else {
            anyhow::bail!("expected an independent spend")
        };
        let point = input.previous_output;
        if point.txid == id {
            let slot = spends
                .get_mut(point.vout as usize)
                .context("unknown payout")?;
            ensure!(slot.replace(tx).is_none(), "duplicate payout spend");
        }
    }
    let ordered = spends
        .into_iter()
        .map(|s| s.context("missing payout spend"))
        .collect::<Result<_>>()?;
    Ok((settlement, ordered))
}

/// Fixture name, public plan, and sizes of observable withdrawal classes.
pub(crate) const RECORDINGS: &[(&str, &str, &[usize])] =
    &[("regtest", "batch", &[4]), ("receipts", "receipts", &[3])];
