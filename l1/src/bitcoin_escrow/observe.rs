//! A payer-signed outpoint identifies the deposit. Only the bound chain
//! determines whether that output exists, is available, or has settled.
use super::{
    agreement::{digest, sign, verify, Policy, Role},
    check_escrow, error, ids, invalid, read,
    spend::{Action, Deposit, Spend},
    Record,
};
use crate::{
    bitcoin_data::decode_hex,
    bitcoin_discovery::{checkpoint, Coin},
    bitcoin_funding,
    bitcoin_inventory::{operation, text, wallet, Kind, State, Wallet},
    bitcoin_machine::Host,
    bitcoin_read::{valid_hash, Result},
    bitcoin_retirement::source_output,
    bitcoin_transaction::hex,
    bitcoin_types::BlockRef,
};
use bitcoin::{consensus::deserialize, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Funding {
    escrow_id: String,
    pub txid: String,
    signature: String,
    account_proof: String,
}
impl Funding {
    fn commitment(policy: &Policy, txid: &str) -> Result<[u8; 32]> {
        digest((
            "bitcoin.escrow.funding.v1",
            policy.commitment()?,
            txid,
            0u32,
        ))
    }
    fn attestation(policy: &Policy, txid: &str, signature: &str) -> Result<String> {
        policy
            .scope
            .attestation("funding", (Self::commitment(policy, txid)?, signature))
    }
    pub async fn issue(h: &Host, policy: &Policy, w: &Wallet<'_>, txid: &str) -> Result<Self> {
        check_escrow(valid_hash(txid), "missing escrow funding transaction")?;
        let signature = sign(
            &policy.payer.signer(&policy.scope, w)?,
            &Self::commitment(policy, txid)?,
        )?;
        let account_proof = policy
            .payer
            .attest(h, Self::attestation(policy, txid, &signature)?)
            .await?;
        let proof = Self {
            escrow_id: policy.escrow_id.clone(),
            txid: txid.into(),
            signature,
            account_proof,
        };
        proof.verify(policy)?;
        Ok(proof)
    }
    pub async fn verify_account(&self, h: &Host, policy: &Policy) -> Result<()> {
        policy
            .payer
            .verify_proof(
                h,
                &Self::attestation(policy, &self.txid, &self.signature)?,
                &self.account_proof,
            )
            .await
    }
    pub fn verify(&self, policy: &Policy) -> Result<()> {
        check_escrow(
            self.escrow_id == policy.escrow_id && valid_hash(&self.txid),
            "invalid escrow funding reference",
        )?;
        verify(
            &policy.payer.public_key,
            &Self::commitment(policy, &self.txid)?,
            &self.signature,
        )
    }
}

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Status {
    Offered,
    Accepted,
    Prepared,
    Cancelled,
    Conflicted,
    Unknown,
    Funding,
    Funded,
    Spending,
    Released,
    Refunded,
    Recovered,
    Spent,
}
impl Status {
    fn complete(self) -> bool {
        matches!(self, Self::Released | Self::Refunded | Self::Recovered)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Observation {
    pub state: Status,
    pub height: u32,
    deposit_address: String,
    deposit_sats: u64,
    confirmations: u32,
    pub spending_txid: Option<String>,
    spending_confirmations: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Placement {
    confirmed: bool,
    height: Option<u32>,
    block_hash: Option<String>,
}
async fn transaction(h: &Host, txid: &str, height: u32) -> Result<Option<(Transaction, u32)>> {
    let status = h.call("transactionStatus", json!([txid])).await;
    if status.is_null() {
        return Ok(None);
    }
    let placement: Placement = read(&status)?;
    let raw = h.call("rawTransaction", json!([txid])).await;
    let bytes = decode_hex(text(&raw).as_bytes()).map_err(|_| invalid())?;
    let tx: Transaction = deserialize(&bytes).map_err(|_| invalid())?;
    check_escrow(
        tx.compute_txid().to_string() == txid,
        "escrow transaction changed",
    )?;
    let confirmations = if placement.confirmed {
        let block = placement.height.ok_or_else(invalid)?;
        let hash = placement.block_hash.ok_or_else(invalid)?;
        check_escrow(
            block > 0
                && block <= height
                && valid_hash(&hash)
                && h.call("blockHash", json!([block])).await == hash,
            "escrow transaction placement changed",
        )?;
        height - block + 1
    } else {
        check_escrow(
            placement.height.is_none() && placement.block_hash.is_none(),
            "unconfirmed transaction has a block placement",
        )?;
        0
    };
    Ok(Some((tx, confirmations)))
}

impl Record {
    // Accept only a payer reference from the local journal (payer), or a
    // signed reference naming this exact agreement (other participants).
    fn reference(
        &self,
        s: &Value,
        uid: &Value,
        supplied: Option<Funding>,
    ) -> Result<(Option<Funding>, Status)> {
        let policy = self.policy();
        if let Some(f) = &supplied {
            f.verify(policy)?;
            check_escrow(
                self.funding.as_ref().is_none_or(|old| old == f),
                "escrow deposit already pinned",
            )?;
        }
        if self.local.role != Role::Payer {
            return Ok((self.funding.clone().or(supplied), Status::Accepted));
        }
        check_escrow(
            supplied.is_none(),
            "payer must use its own funding operation",
        )?;
        let Some(id) = &self.funding_operation_id else {
            return Ok((None, Status::Offered));
        };
        let op = operation(s, id, uid)?;
        check_escrow(
            op.kind == Kind::EscrowFunding
                && op.review["escrow"]["offer"] == json!(self.offer)
                && text(op.wallet_id()) == self.wallet_id,
            "escrow funding operation changed",
        )?;
        match op.state {
            State::Prepared => return Ok((None, Status::Prepared)),
            State::Cancelled => return Ok((None, Status::Cancelled)),
            State::Conflicted => return Ok((None, Status::Conflicted)),
            State::Signed | State::Pending | State::Confirmed => {}
        }
        let receipt = op.receipt.as_ref().ok_or_else(invalid)?;
        let txid = text(&receipt["txid"]);
        check_escrow(valid_hash(txid), "missing escrow funding transaction")?;
        let proof = self.funding.as_ref().ok_or_else(invalid)?;
        check_escrow(proof.txid == txid, "escrow deposit changed")?;
        Ok((Some(proof.clone()), Status::Unknown))
    }

    async fn observe(
        &self,
        h: &Host,
        w: &Wallet<'_>,
        funding: Option<&Funding>,
        initial: Status,
    ) -> Result<Observation> {
        let before = checkpoint(&h.call("checkpoint", json!([])).await)?;
        let height = u32::try_from(read::<BlockRef>(&before)?.height).map_err(|_| invalid())?;
        let policy = self.policy();
        let deposit = Deposit::new(policy)?;
        let mut result = Observation {
            state: initial,
            height,
            deposit_address: deposit.address.clone(),
            deposit_sats: policy.deposit(),
            confirmations: 0,
            spending_txid: None,
            spending_confirmations: 0,
        };
        if let Some(f) = funding {
            f.verify(policy)?;
            result.state = result.read_chain(h, policy, &deposit, &f.txid).await?;
        }
        check_escrow(
            before == checkpoint(&h.call("checkpoint", json!([])).await)?,
            "bitcoin chain changed during escrow inspection",
        )?;
        bitcoin_funding::observe(h, self.network(), w.chain(self.network())).await?;
        Ok(result)
    }
    pub(super) async fn current(
        &self,
        h: &Host,
        state: &Value,
        uid: &Value,
    ) -> Result<Observation> {
        let funding = self
            .funding
            .as_ref()
            .ok_or_else(|| error("inspect the escrow deposit first"))?;
        let (proof, _) = self.reference(state, uid, None)?;
        check_escrow(
            proof.as_ref() == Some(funding),
            "escrow deposit unavailable",
        )?;
        self.observe(
            h,
            &wallet(state, &self.wallet_id)?,
            Some(funding),
            Status::Unknown,
        )
        .await
    }
}

impl Observation {
    async fn read_chain(
        &mut self,
        h: &Host,
        policy: &Policy,
        deposit: &Deposit,
        txid: &str,
    ) -> Result<Status> {
        let Some((tx, depth)) = transaction(h, txid, self.height).await? else {
            return Ok(Status::Unknown);
        };
        check_escrow(
            !tx.is_coinbase() && tx.output.first() == Some(&deposit.output),
            "escrow funding output differs from agreement",
        )?;
        self.confirmations = depth;
        if depth == 0 {
            return Ok(Status::Funding);
        }
        let coin = Coin::reviewed(
            &json!({"txid":txid, "outputIndex":0, "valueSats":policy.deposit(),
            "script":hex(deposit.output.script_pubkey.as_bytes())}),
        );
        let output = source_output(h, &coin).await?;
        check_escrow(
            output.confirmed() && output.mature,
            "escrow funding is not confirmed",
        )?;
        if !output.spent {
            return Ok(Status::Funded);
        }
        let id = text(&output.spending_txid);
        check_escrow(valid_hash(id), "escrow spender unavailable")?;
        let (spend, depth) = transaction(h, id, self.height)
            .await?
            .ok_or_else(|| error("unknown escrow spend"))?;
        check_escrow(
            spend.input.iter().any(|i| {
                i.previous_output.txid == tx.compute_txid() && i.previous_output.vout == 0
            }),
            "transaction does not spend escrow",
        )?;
        self.spending_txid = Some(id.into());
        self.spending_confirmations = depth;
        check_escrow(
            depth <= self.confirmations,
            "escrow spend precedes the deposit",
        )?;
        let block = self.height - depth + 1;
        for (action, status) in [
            (Action::Release, Status::Released),
            (Action::Refund, Status::Refunded),
            (Action::Timeout, Status::Recovered),
        ] {
            if Spend::new(policy, txid, action)?.recognizes(&spend)? {
                if depth == 0 {
                    return Ok(Status::Spending);
                }
                check_escrow(
                    block > action.height(policy),
                    "escrow spend precedes its lock height",
                )?;
                return Ok(status);
            }
        }
        // An unrelated or unwitnessed spend is never a settlement.
        Ok(Status::Spent)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Inspect {
    escrow_id: String,
    #[serde(default, deserialize_with = "super::packet")]
    funding: Option<Funding>,
}
pub(super) async fn inspect(h: &Host, uid: &Value, request: Inspect) -> Result<Value> {
    let (s, row) = Record::open(h, &request.escrow_id).await?;
    let (proof, initial) = row.reference(&s, uid, request.funding)?;
    if row.funding.is_none() {
        if let Some(proof) = &proof {
            proof.verify_account(h, row.policy()).await?;
        }
    }
    let observed = row
        .observe(h, &wallet(&s, &row.wallet_id)?, proof.as_ref(), initial)
        .await?;
    let mut updated = row.clone();
    if row.funding.is_none() && proof.is_some() {
        updated.funding = proof;
        row.replace(h, updated.clone(), None).await;
    }
    let mut summary = updated.summary();
    summary["chain"] = json!(observed);
    Ok(summary)
}

pub(crate) async fn retire(
    h: &Host,
    s: &Value,
    w: &Wallet<'_>,
    net: &str,
    uid: &Value,
) -> Result<()> {
    for id in ids(s)? {
        let record = Record::retained(h, s, id).await?;
        if record.wallet_id != w.id || record.network() != net {
            continue;
        }
        let (funding, initial) = record.reference(s, uid, None)?;
        let observation = record.observe(h, w, funding.as_ref(), initial).await?;
        let pending = "resolve outstanding bitcoin escrow before retiring this wallet";
        if funding.is_some() {
            check_escrow(observation.state.complete(), pending)?;
        } else if record.local.role != Role::Payer {
            // A payer may have the signed acceptance even when the deposit
            // reference never reached this device.
            check_escrow(observation.height >= record.policy().refund_height, pending)?;
        }
        let unspent = h
            .call("unspent", json!([observation.deposit_address]))
            .await;
        check_escrow(unspent.as_array().is_some_and(Vec::is_empty), pending)?;
    }
    Ok(())
}
