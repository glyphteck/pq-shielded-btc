//! Collecting a payout is a separate one-time decision. Distinguish
//! the public coin, the local authorization and current node observations.
use super::*;
use crate::index::{Inclusion, PaymentHistory, Verified};
use bitcoin::{OutPoint, consensus::deserialize};
use glyphteck_delivery::recovery::SigningState;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Confirmed UTXO, no mempool spend and no local sweep decision.
    Unspent,
    /// The one-time record has committed to a request. Resume that request.
    Signing,
    /// A signed sweep exists and is absent from this node's mempool.
    Signed(Txid),
    /// This node has the exact sweep including its witness.
    InMempool(Txid),
    /// A spend is present but does not match a completed local decision.
    OtherSpend(Txid),
    /// The exact sweep, including its witness, was included on this branch.
    Confirmed(Inclusion),
    /// A different spend or a spend without a completed local decision.
    OtherConfirmed(Inclusion),
    /// The node no longer offers the UTXO and the index lacks its spender.
    Unavailable,
}

/// Private. Combining entries discloses common ownership to the reader.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Output {
    pub point: OutPoint,
    pub sats: u64,
    pub status: Status,
}

/// Each listed output is backed by a verified history. Track the depth
/// of both the payout and the last required data on the current branch.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub settlement: Inclusion,
    pub completion: Inclusion,
    pub outputs: Vec<Output>,
}

/// Prevent a wallet from linking two payouts by sending them to the same
/// script. Reserve before signing, so even an interrupted request has a
/// claim. Keep script identifiers out of local filenames using a private
/// per-wallet salt. The signing decision still binds the exact transaction.
pub(super) fn reserve_destination(
    seed: &Backup,
    point: OutPoint,
    to: &bitcoin::Script,
) -> Result<()> {
    let record = seed.reopen()?;
    let salt: [u8; 32] = record.remember("sweep-salt", b"signet/v1", || Ok(rand::random()))?;
    let id = crate::ledger::hash_domain(b"signet/sweep", &[&salt, to.as_bytes()]);
    let name = format!("sweep-{}", hex::encode(id));
    let owner: OutPoint = record.remember(&name, to.as_bytes(), || Ok(point))?;
    ensure!(owner == point, "use a separate address for each collection");
    Ok(())
}

fn state(
    coin: &Coin,
    key: &Backup,
    available: bool,
    pending: Option<&Transaction>,
    confirmed: Option<(&Transaction, Inclusion)>,
) -> Result<Status> {
    ensure!(
        !available || confirmed.is_none(),
        "indexed spend conflicts with confirmed output"
    );
    if !available {
        ensure!(pending.is_none(), "payment changed during lookup");
        if confirmed.is_none() {
            return Ok(Status::Unavailable);
        }
    }
    let decision = key.reopen()?.signing_state()?;
    let signed = match decision {
        SigningState::Signed(bytes) => {
            let tx: Transaction = deserialize(&bytes)?;
            ensure!(tx.output.len() == 1, "unexpected sweep");
            let outputs = recipient(coin, tx.output[0].script_pubkey.clone())?;
            crate::pqsb::verify_payment(coin, &tx, &outputs)?;
            Some(tx)
        }
        SigningState::Pending if pending.is_none() && confirmed.is_none() => {
            return Ok(Status::Signing);
        }
        SigningState::Pending | SigningState::Unused => None,
    };
    if let Some((tx, included)) = confirmed {
        return Ok(if signed.as_ref() == Some(tx) {
            Status::Confirmed(included)
        } else {
            Status::OtherConfirmed(included)
        });
    }
    Ok(match (signed, pending) {
        (Some(tx), Some(observed)) if &tx == observed => Status::InMempool(tx.compute_txid()),
        (_, Some(tx)) => Status::OtherSpend(tx.compute_txid()),
        (Some(tx), None) => Status::Signed(tx.compute_txid()),
        (None, None) => Status::Unspent,
    })
}

// Query every public payout in bitcoin order before selecting privately.
// Never put an owner's list of destinations into an RPC request.
fn inspect(
    node: &impl Policy,
    view: &Verified,
    all: &[Coin],
    mut unspent: impl FnMut(&Coin, Checkpoint) -> Result<bool>,
    mine: impl IntoIterator<Item = (Coin, Backup)>,
) -> Result<Vec<Output>> {
    let parent = all.first().context("empty payout list")?.point.txid;
    ensure!(
        all.iter().all(|c| c.point.txid == parent),
        "mixed settlements"
    );
    let spent = view.confirmed_spends(parent)?;
    let points = all.iter().map(|c| c.point).collect::<Vec<_>>();
    node.with_pending(view.checkpoint(), &points, |snapshot| {
        let available = all
            .iter()
            .map(|coin| unspent(coin, view.checkpoint()))
            .collect::<Result<Vec<_>>>()?;
        let mut list = vec![];
        for (coin, backup) in mine {
            let pos = usize::try_from(coin.point.vout)?;
            ensure!(all.get(pos) == Some(&coin), "payout not in settlement");
            let confirmed = match spent.get(&coin.point.vout) {
                Some(&location) => Some((view.transaction(location.txid)?, location)),
                None => None,
            };
            list.push(Output {
                point: coin.point,
                sats: coin.sats(),
                status: state(
                    &coin,
                    &backup,
                    available[pos],
                    snapshot.spender(coin.point),
                    confirmed,
                )?,
            });
        }
        list.sort_unstable_by_key(|o| o.point.vout);
        Ok(list)
    })
}

pub(crate) fn inventory(
    store: &Store,
    seed: &Backup,
    view: &Verified,
    paid: &PaymentHistory,
) -> Result<Inventory> {
    let mine = owned(seed, paid)?
        .into_iter()
        .enumerate()
        .map(|(i, coin)| {
            let key = store.existing(&crate::payments::withdrawal_key(i))?;
            Ok((coin, key))
        })
        .collect::<Result<Vec<_>>>()?;
    let outputs = inspect(
        &Core,
        view,
        &paid.payouts,
        |coin, tip| Core.confirmed_unspent(coin, tip),
        mine,
    )?;
    Ok(Inventory {
        settlement: paid.settlement,
        completion: paid.completion,
        outputs,
    })
}

#[cfg(test)]
#[path = "../../tests/rounds/payouts.rs"]
mod tests;
