//! A returning funder may find only the publication parent relayed.
//! Never consume another one-use key just to retry that parent.
use super::*;

pub(super) fn require_source(
    node: &impl Policy,
    tip: Checkpoint,
    deposit: &Coin,
    parent: Option<&Transaction>,
) -> Result<()> {
    let Some(parent) = parent else {
        return node.require_unspent(deposit, tip);
    };
    ensure!(
        parent.input.len() == 1 && parent.input[0].previous_output == deposit.point,
        "wrong reserve parent"
    );
    let reserve = Coin::at(parent, 0)?;
    node.with_pending(tip, &[deposit.point, reserve.point], |pending| {
        ensure!(
            pending.spender(reserve.point).is_none(),
            "reserve already spent"
        );
        if !pending.contains(parent)? && !node.confirmed_unspent(&reserve, tip)? {
            ensure!(
                node.confirmed_unspent(deposit, tip)?,
                "funding spent or unavailable"
            );
            node.check(&[(parent, fee(&parent.output))])?;
        }
        Ok(())
    })
}

/// Return the unrelayed suffix of an already verified refund. Confirmation
/// comes only from the active branch. Mempool entries may disappear.
pub(super) fn remaining<'a>(
    node: &impl Policy,
    view: &crate::index::Verified,
    txs: &'a [Transaction],
) -> Result<&'a [Transaction]> {
    ensure!(
        (1..=2).contains(&txs.len()) && txs.iter().all(|tx| tx.input.len() == 1),
        "invalid refund package"
    );
    if let [parent, child] = txs {
        ensure!(
            child.input[0].previous_output == bitcoin::OutPoint::new(parent.compute_txid(), 0),
            "unrelated refund transactions"
        );
    }
    let points = txs
        .iter()
        .map(|tx| tx.input[0].previous_output)
        .collect::<Vec<_>>();
    node.with_pending(view.checkpoint(), &points, |pending| {
        let mut prefix = 0;
        for (i, tx) in txs.iter().enumerate() {
            if view.confirmed(tx)? || pending.contains(tx)? {
                ensure!(i == prefix, "missing refund parent");
                prefix += 1;
            }
        }
        let missing = &txs[prefix..];
        if !missing.is_empty() {
            node.check(
                &missing
                    .iter()
                    .map(|tx| (tx, fee(&tx.output)))
                    .collect::<Vec<_>>(),
            )?;
        }
        Ok(missing)
    })
}
