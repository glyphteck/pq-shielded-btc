//! A review is local and expires. A returned approval is an irrevocable
//! Bitcoin signature. A timeout can recover an unspent output even when a
//! counterparty disappeared after receiving a cooperative signature.
use super::{
    agreement::Policy,
    check_escrow, error, invalid,
    observe::Status,
    read,
    spend::{Action, Approval, Spend},
    Record,
};
use crate::{
    bitcoin_inventory::{number, wallet},
    bitcoin_journal::{broadcast, REVIEW_MS},
    bitcoin_machine::Host,
    bitcoin_read::Result,
    bitcoin_transaction::SignedTx,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Review {
    kind: String,
    escrow_id: String,
    wallet_id: String,
    pub(super) policy: Policy,
    funding_txid: String,
    #[serde(deserialize_with = "crate::bitcoin_types::word")]
    action: Action,
    destination: String,
    amount_sats: u64,
    fee_sats: u64,
    lock_height: u32,
    txid: String,
    expires_at: u64,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Signed {
    pub approval: Approval,
    peer: Option<Approval>,
    transaction: Option<SignedTx>,
}

impl Record {
    // Recovery exports approvals without a live chat. Recheck the signer,
    // review, counter-signature and exact retained bytes before returning any.
    pub(super) fn validate_settlement(&self) -> Result<()> {
        if let Some(review) = &self.review {
            check_escrow(
                self.reviewed(review.action, review.expires_at)? == *review,
                "stored escrow review changed",
            )?;
        }
        for (timeout, signed) in [(false, &self.cooperative), (true, &self.timeout)] {
            let Some(signed) = signed else { continue };
            let own = &signed.approval;
            check_escrow(
                own.role == self.local.role && timeout == (own.action == Action::Timeout),
                "stored escrow approval changed",
            )?;
            let spend = self.spend(own.action)?;
            match &signed.transaction {
                Some(tx) => check_escrow(
                    spend.finalize(own, signed.peer.as_ref())? == *tx,
                    "stored escrow transaction changed",
                )?,
                None if signed.peer.is_none() => spend.verify(own)?,
                None => return Err(invalid()),
            }
        }
        Ok(())
    }

    fn spend(&self, action: Action) -> Result<Spend<'_>> {
        let funding = self
            .funding
            .as_ref()
            .ok_or_else(|| error("inspect the escrow deposit first"))?;
        Spend::new(self.policy(), &funding.txid, action)
    }
    fn reviewed(&self, action: Action, expires_at: u64) -> Result<Review> {
        let policy = self.policy();
        let txid = self.spend(action)?.txid;
        Ok(Review {
            kind: "bitcoin-escrow-settlement".into(),
            escrow_id: self.id().into(),
            wallet_id: self.wallet_id.clone(),
            policy: policy.clone(),
            funding_txid: self.funding.as_ref().ok_or_else(invalid)?.txid.clone(),
            action,
            destination: action.destination(policy).into(),
            amount_sats: policy.amount_sats,
            fee_sats: policy.settlement_fee_sats,
            lock_height: action.height(policy),
            txid,
            expires_at,
        })
    }
    fn signed(&self, action: Action) -> &Option<Signed> {
        if action == Action::Timeout {
            &self.timeout
        } else {
            &self.cooperative
        }
    }
    fn save_signed(&mut self, action: Action, signed: Signed) {
        if action == Action::Timeout {
            self.timeout = Some(signed);
        } else {
            self.cooperative = Some(signed);
        }
    }
    async fn available(&self, h: &Host, state: &Value, uid: &Value, action: Action) -> Result<()> {
        check_escrow(
            action == Action::Timeout || self.timeout.is_none(),
            "escrow recovery already approved",
        )?;
        let observed = self.current(h, state, uid).await?;
        check_escrow(
            observed.state == Status::Funded,
            "confirmed unspent escrow required",
        )?;
        action.admit(self.policy(), self.local.role, observed.height)
    }
}
async fn now(h: &Host) -> Result<u64> {
    number(&h.call("now", json!([])).await).ok_or_else(invalid)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Prepare {
    escrow_id: String,
    #[serde(deserialize_with = "crate::bitcoin_types::word")]
    action: Action,
}
pub(super) async fn prepare(h: &Host, uid: &Value, request: Prepare) -> Result<Value> {
    let (state, row) = Record::open(h, &request.escrow_id).await?;
    let action = request.action;
    check_escrow(
        row.signed(action).is_none(),
        "escrow approval already issued",
    )?;
    row.available(h, &state, uid, action).await?;
    let review = row.reviewed(action, now(h).await? + REVIEW_MS)?;
    let mut next = row.clone();
    next.review = Some(review.clone());
    row.replace(h, next, None).await;
    Ok(json!(review))
}
pub(super) async fn approve(h: &Host, uid: &Value, input: &Value) -> Result<Value> {
    let review: Review = read(input)?;
    let (state, row) = Record::open(h, &review.escrow_id).await?;
    let action = review.action;
    check_escrow(
        row.review.as_ref() == Some(&review)
            && json!(review) == *input
            && row.reviewed(action, review.expires_at)? == review,
        "escrow review changed",
    )?;
    if let Some(saved) = row.signed(action) {
        row.spend(action)?.verify(&saved.approval)?;
        return Ok(json!(saved.approval));
    }
    check_escrow(now(h).await? < review.expires_at, "escrow review expired")?;
    row.available(h, &state, uid, action).await?;
    let policy = row.policy();
    let signer = policy
        .party(row.local.role)?
        .signer(&policy.scope, &wallet(&state, &row.wallet_id)?)?;
    let approval = row.spend(action)?.approve(row.local.role, &signer)?;
    let mut next = row.clone();
    next.save_signed(
        action,
        Signed {
            approval: approval.clone(),
            peer: None,
            transaction: None,
        },
    );
    row.replace(h, next, Some(review.expires_at)).await;
    Ok(json!(approval))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Settle {
    escrow_id: String,
    #[serde(deserialize_with = "crate::bitcoin_types::word")]
    action: Action,
    #[serde(default, deserialize_with = "super::packet")]
    approval: Option<Approval>,
}
pub(super) async fn settle(h: &Host, uid: &Value, request: Settle) -> Result<Value> {
    let (state, row) = Record::open(h, &request.escrow_id).await?;
    let action = request.action;
    let mut signed = row
        .signed(action)
        .clone()
        .ok_or_else(|| error("approve the local escrow review first"))?;
    check_escrow(
        signed.approval.role == row.local.role && signed.approval.action == action,
        "different settlement already authorized",
    )?;
    if let Some(peer) = request.approval {
        check_escrow(
            signed.peer.as_ref().is_none_or(|p| p == &peer),
            "escrow cosigner changed",
        )?;
        signed.peer = Some(peer);
    }
    let tx = row
        .spend(action)?
        .finalize(&signed.approval, signed.peer.as_ref())?;
    check_escrow(
        signed.transaction.as_ref().is_none_or(|s| s == &tx),
        "escrow settlement bytes changed",
    )?;
    let observation = row.current(h, &state, uid).await?;
    if let Some(spender) = &observation.spending_txid {
        check_escrow(
            spender == &tx.txid && observation.state != Status::Spent,
            "escrow spent by another transaction",
        )?;
        return Ok(
            json!({"escrowId":row.id(),"txid":spender,"state":observation.state,"action":action}),
        );
    }
    check_escrow(
        observation.state == Status::Funded,
        "confirmed unspent escrow required",
    )?;
    action.admit(row.policy(), row.local.role, observation.height)?;
    check_escrow(
        action == Action::Timeout || row.timeout.is_none(),
        "escrow recovery already approved",
    )?;
    if signed.transaction.is_none() {
        signed.transaction = Some(tx.clone());
        let mut next = row.clone();
        next.save_signed(action, signed);
        row.replace(h, next, None).await;
    }
    let w = wallet(&state, &row.wallet_id)?;
    crate::bitcoin_funding::observe(h, row.network(), w.chain(row.network())).await?;
    broadcast(h, &tx, false).await?;
    Ok(json!({"escrowId":row.id(),"txid":tx.txid,"state":"submitted","action":action}))
}
