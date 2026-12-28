//! Reuse the ordinary direct-wallet input selection, inscription checks,
//! review, exact signed bytes, conflict reconciliation and retry operation.
use super::{
    agreement::{Consent, Role},
    check_escrow, invalid, read,
    spend::Deposit,
    Funding, Offer, Record,
};
use crate::{
    bitcoin_inventory::{self as inv, active, operation, text, Kind, Operation, State},
    bitcoin_journal,
    bitcoin_machine::Host,
    bitcoin_read::Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Request {
    escrow_id: String,
    #[serde(deserialize_with = "super::packet")]
    acceptances: Vec<Consent>,
    outpoints: Vec<String>,
    fee_rate: Option<f64>,
    max_fee_sats: u64,
    operation_id: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Accepted {
    offer: Offer,
    acceptances: Vec<Consent>,
}
impl Accepted {
    async fn verify_proofs(&self, h: &Host) -> Result<()> {
        for consent in &self.acceptances {
            self.offer.policy.verify_consent_proof(h, consent).await?;
        }
        Ok(())
    }

    fn deposit(&self, record: &Record) -> Result<Deposit> {
        let policy = &self.offer.policy;
        check_escrow(
            record.local.role == Role::Payer
                && record.offer == self.offer
                && record.local == self.offer.consent
                && self.acceptances.len() == 1 + usize::from(policy.arbiter.is_some()),
            "all escrow participants must accept the same offer",
        )?;
        for (role, _) in policy.participants().skip(1) {
            let consent = self
                .acceptances
                .iter()
                .find(|a| a.role == role)
                .ok_or_else(|| super::error("missing escrow acceptance"))?;
            policy.verify_consent(consent)?;
        }
        Deposit::new(policy)
    }
}
pub(super) async fn prepare(h: &Host, uid: &Value, request: Request) -> Result<Value> {
    let (state, record) = Record::open(h, &request.escrow_id).await?;
    available(&state, &record, uid)?;
    let accepted = Accepted {
        offer: record.offer.clone(),
        acceptances: request.acceptances,
    };
    let deposit = accepted.deposit(&record)?;
    accepted.verify_proofs(h).await?;
    check_escrow(
        record.policy().authenticate(h).await? == Role::Payer,
        "payer required",
    )?;
    let request = json!({
        "walletId": record.wallet_id, "uid": uid, "network": record.network(),
        "escrow": accepted, "amountSats": record.policy().deposit(), "destination": deposit.address,
        "outpoints": request.outpoints, "feeRate": request.fee_rate, "maxFeeSats": request.max_fee_sats,
        "operationId": request.operation_id,
    });
    bitcoin_journal::prepare(h, Kind::EscrowFunding, &request).await
}

fn available(state: &Value, record: &Record, uid: &Value) -> Result<()> {
    check_escrow(record.funding.is_none(), "escrow already funded")?;
    if let Some(id) = &record.funding_operation_id {
        check_escrow(
            operation(state, id, uid)?.state == State::Cancelled,
            "escrow already has a funding operation",
        )?;
    }
    Ok(())
}
fn reviewed(state: &Value, op: &Operation) -> Result<(Record, Accepted)> {
    let accepted: Accepted = read(&op.review["escrow"])?;
    let row = Record::load(state, &accepted.offer.policy.escrow_id)?;
    let deposit = accepted.deposit(&row)?;
    check_escrow(
        op.kind == Kind::EscrowFunding
            && op.network == row.network()
            && text(op.wallet_id()) == row.wallet_id
            && op.review["destination"] == deposit.address
            && op.review["amountSats"] == row.policy().deposit(),
        "escrow funding review changed",
    )?;
    Ok((row, accepted))
}

// Pin one review per agreement. The journal checks and reserves the
// inputs atomically when the user approves that review.
pub(crate) fn reserve(state: &mut Value, op: &Operation) -> Result<()> {
    let (row, _) = reviewed(state, op)?;
    available(state, &row, &op.review["uid"])?;
    state["escrows"][row.id()]["fundingOperationId"] = json!(op.id);
    Ok(())
}
async fn authorized(h: &Host, state: &Value, op: &Operation) -> Result<Record> {
    active(state)?;
    let (row, accepted) = reviewed(state, op)?;
    check_escrow(
        row.funding_operation_id.as_deref() == Some(op.id.as_str())
            && operation(state, &op.id, &op.review["uid"])? == *op,
        "escrow operation changed",
    )?;
    row.verify_proofs(h).await?;
    accepted.verify_proofs(h).await?;
    Ok(row)
}

pub(crate) async fn admit_funding(h: &Host, op: &Operation) -> Result<()> {
    let row = authorized(h, &h.read().await, op).await?;
    check_escrow(
        row.funding.is_none() && row.policy().authenticate(h).await? == Role::Payer,
        "escrow funding authority changed",
    )?;
    let net = row.network();
    inv::chain(
        &h.call("identity", json!([])).await,
        net,
        Some(&op.review["chain"]),
    )?;
    let outputs = h.call("unspent", json!([op.review["destination"]])).await;
    check_escrow(
        outputs.as_array().is_some_and(Vec::is_empty),
        "escrow output already exists",
    )
}

// Only the transition to signed may issue an outpoint proof. The journal
// installs both in the same inventory mutation, before any relay effect.
pub(crate) struct AuthorizedDeposit {
    previous: Record,
    funding: Funding,
}
impl AuthorizedDeposit {
    pub(crate) fn pin(&self, state: &mut Value) -> Result<()> {
        let row = &mut state["escrows"][self.previous.id()];
        check_escrow(*row == json!(self.previous), "escrow agreement changed")?;
        row["funding"] = json!(self.funding);
        Ok(())
    }
}

pub(crate) async fn authorize_deposit(
    h: &Host,
    op: &Operation,
    txid: &str,
) -> Result<AuthorizedDeposit> {
    let state = h.read().await;
    let previous = authorized(h, &state, op).await?;
    check_escrow(
        op.state == State::Prepared && previous.funding.is_none(),
        "escrow already signed",
    )?;
    previous.policy().open_at(super::tip(h).await?)?;
    let payer = inv::wallet(&state, &previous.wallet_id)?;
    let funding = Funding::issue(h, previous.policy(), &payer, txid).await?;
    Ok(AuthorizedDeposit { previous, funding })
}

pub(crate) async fn verify_resume(h: &Host, op: &Operation, txid: &str) -> Result<()> {
    let row = authorized(h, &h.read().await, op).await?;
    check_escrow(
        row.funding.as_ref().is_some_and(|proof| proof.txid == txid)
            && op
                .receipt
                .as_ref()
                .is_some_and(|receipt| receipt["txid"] == txid),
        "signed escrow deposit changed",
    )
}
