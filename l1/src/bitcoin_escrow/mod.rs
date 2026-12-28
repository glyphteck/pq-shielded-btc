//! Private, chat-bound Bitcoin agreements. The encrypted direct wallet owns
//! the accepted terms and settlement authority independently of chat history.
mod agreement;
mod funding;
mod observe;
mod settlement;
mod spend;
#[cfg(test)]
mod tests;

use crate::{
    bitcoin_discovery::checkpoint,
    bitcoin_inventory::{self as inv, active, check, text, wallet},
    bitcoin_machine::Host,
    bitcoin_read::{Failure, Result},
    bitcoin_types::{object, BlockRef, Command},
};
use agreement::{Chat, Consent, Participant, Policy, Role, Scope};
use observe::Funding;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use settlement::{Review, Signed};

pub(crate) use funding::{admit_funding, authorize_deposit, reserve, verify_resume};
pub(crate) use observe::retire;

// Restrict creation and imported policies together until live use is authorized.
const NETWORK: &str = "REGTEST";

fn error(message: &'static str) -> Failure {
    Failure::coded("bitcoin/escrow", message)
}
fn invalid() -> Failure {
    error("invalid bitcoin escrow")
}
fn check_escrow(ok: bool, message: &'static str) -> Result<()> {
    check(ok, "bitcoin/escrow", message)
}
fn read<'a, T: Deserialize<'a>>(value: &'a Value) -> Result<T> {
    object(value).ok_or_else(invalid)
}
// Signed packets are passed between clients unchanged. In particular, a
// positional array is never an alternative spelling of a signed object.
fn packet<'de, D, T>(de: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned + Serialize,
{
    use serde::de::Error;
    let input = Value::deserialize(de)?;
    let decoded = T::deserialize(&input).map_err(D::Error::custom)?;
    if json!(decoded) != input {
        return Err(D::Error::custom("noncanonical bitcoin escrow packet"));
    }
    Ok(decoded)
}
async fn tip(h: &Host) -> Result<u32> {
    let observed = checkpoint(&h.call("checkpoint", json!([])).await)?;
    u32::try_from(read::<BlockRef>(&observed)?.height).map_err(|_| invalid())
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Offer {
    policy: Policy,
    consent: Consent,
}
impl Offer {
    fn verify(&self) -> Result<()> {
        self.policy.validate()?;
        check_escrow(self.consent.role == Role::Payer, "payer consent required")?;
        self.policy.verify_consent(&self.consent)
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Record {
    wallet_id: String,
    offer: Offer,
    local: Consent,
    funding_operation_id: Option<String>,
    funding: Option<Funding>,
    review: Option<Review>,
    cooperative: Option<Signed>,
    timeout: Option<Signed>,
}

impl Record {
    fn policy(&self) -> &Policy {
        &self.offer.policy
    }
    fn id(&self) -> &str {
        &self.policy().escrow_id
    }
    fn network(&self) -> &str {
        &self.policy().scope.network
    }
    fn validate(&self, state: &Value, id: &str) -> Result<()> {
        check_escrow(
            inv::valid_id(id) && self.id() == id,
            "escrow identity changed",
        )?;
        self.offer.verify()?;
        let policy = self.policy();
        let local = self.local.role;
        policy
            .party(local)?
            .signer(&policy.scope, &wallet(state, &self.wallet_id)?)?;
        if local == Role::Payer {
            check_escrow(self.local == self.offer.consent, "payer approval changed")?;
        } else {
            check_escrow(
                self.funding_operation_id.is_none(),
                "only the payer can deposit",
            )?;
            policy.verify_consent(&self.local)?;
        }
        if let Some(proof) = &self.funding {
            proof.verify(policy)?;
        }
        self.validate_settlement()
    }
    fn load(state: &Value, id: &str) -> Result<Self> {
        let row: Self = read(&state["escrows"][id])?;
        row.validate(state, id)?;
        Ok(row)
    }
    // The encrypted wallet retains the admitted pins, not a dependency on
    // the chat service. Recovery verifies proofs without issuing new ones.
    async fn verify_proofs(&self, h: &Host) -> Result<()> {
        let policy = self.policy();
        policy.verify_consent_proof(h, &self.offer.consent).await?;
        if self.local.role != Role::Payer {
            policy.verify_consent_proof(h, &self.local).await?;
        }
        if let Some(proof) = &self.funding {
            proof.verify_account(h, policy).await?;
        }
        Ok(())
    }
    async fn retained(h: &Host, state: &Value, id: &str) -> Result<Self> {
        let row = Self::load(state, id)?;
        row.verify_proofs(h).await?;
        Ok(row)
    }
    async fn open(h: &Host, id: &str) -> Result<(Value, Self)> {
        let state = h.read().await;
        active(&state)?;
        let row = Self::retained(h, &state, id).await?;
        h.call("useChain", json!([row.network()])).await;
        let w = wallet(&state, &row.wallet_id)?;
        crate::bitcoin_funding::observe(h, row.network(), w.chain(row.network())).await?;
        Ok((state, row))
    }
    // Compare the complete old agreement on every CAS retry. Other wallet
    // work may proceed, but no concurrent approval can be overwritten.
    async fn replace(&self, h: &Host, changed: Self, expires_at: Option<u64>) {
        let previous = self.clone();
        h.update_at(None, move |mut state, now| {
            active(&state)?;
            let id = previous.id();
            check_escrow(
                state["escrows"][id] == json!(previous)
                    && expires_at.is_none_or(|deadline| deadline > now),
                "escrow changed or review expired",
            )?;
            state["escrows"][id] = json!(changed);
            Ok(state)
        })
        .await;
    }
    fn summary(&self) -> Value {
        json!({
            "escrowId": self.id(), "walletId": self.wallet_id, "role": self.local.role,
            "offer": self.offer, "consent": self.local, "fundingOperationId": self.funding_operation_id,
            "funding": self.funding, "review": self.review,
            "approval": self.cooperative.as_ref().map(|s| &s.approval),
            "timeoutApproval": self.timeout.as_ref().map(|s| &s.approval),
        })
    }
}

fn ids(state: &Value) -> Result<impl Iterator<Item = &String>> {
    let rows = state
        .get("escrows")
        .map(|v| v.as_object().ok_or_else(invalid))
        .transpose()?;
    Ok(rows.into_iter().flat_map(|m| m.keys()))
}

async fn register(h: &Host, wallet_id: String, offer: Offer, local: Consent) -> Result<Value> {
    let record = Record {
        wallet_id,
        offer,
        local,
        funding_operation_id: None,
        funding: None,
        review: None,
        cooperative: None,
        timeout: None,
    };
    let result = if record.local.role == Role::Payer {
        json!(record.offer)
    } else {
        json!(record.local)
    };
    h.update(None, move |mut state| {
        active(&state)?;
        let id = record.id();
        record.validate(&state, id)?;
        let key_id = &record.policy().party(record.local.role)?.key_id;
        for key in ids(&state)? {
            let other: Record = read(&state["escrows"][key])?;
            check_escrow(
                key != id && &other.policy().party(other.local.role)?.key_id != key_id,
                "escrow or participant key already in use",
            )?;
        }
        state["escrows"][id] = json!(record);
        Ok(state)
    })
    .await;
    Ok(result)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Issue {
    wallet_id: String,
    network: String,
    chat_id: String,
}
async fn issue(h: &Host, request: &Issue) -> Result<(Value, Scope, Participant)> {
    let Issue {
        wallet_id,
        network,
        chat_id,
    } = request;
    check_escrow(network == NETWORK, "escrow requires REGTEST")?;
    let chat = Chat::load(h, chat_id).await?;
    let state = inv::bind(h, wallet_id, network, true).await?;
    let w = wallet(&state, wallet_id)?;
    let scope = Scope::new(&chat.application, chat_id, network, &w)?;
    let participant = Participant::issue(h, &w, &scope, &chat).await?;
    Ok((state, scope, participant))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Propose {
    wallet_id: String,
    network: String,
    chat_id: String,
    #[serde(deserialize_with = "packet")]
    payee: Participant,
    #[serde(default, deserialize_with = "packet")]
    arbiter: Option<Participant>,
    amount_sats: u64,
    settlement_fee_sats: u64,
    release_height: Option<u32>,
    refund_height: Option<u32>,
    release_after_blocks: Option<u32>,
    refund_after_blocks: Option<u32>,
    terms: String,
}
// Relative values are a proposal convenience. Signers and the chain see
// only absolute block heights. Reopening the offer cannot move its window.
fn heights(
    tip: u32,
    release: Option<u32>,
    refund: Option<u32>,
    release_after: Option<u32>,
    refund_after: Option<u32>,
) -> Result<(u32, u32)> {
    let (first, last) = match (release, refund, release_after, refund_after) {
        (first, Some(last), None, None) => (first.unwrap_or(0), last),
        (None, None, first, Some(last)) => (
            first
                .map_or(Some(0), |n| tip.checked_add(n))
                .ok_or_else(invalid)?,
            tip.checked_add(last).ok_or_else(invalid)?,
        ),
        _ => return Err(error("choose absolute heights or block delays for escrow")),
    };
    check_escrow(
        first < last && last < 500_000_000 && tip.saturating_add(1) < last,
        "invalid escrow funding window",
    )?;
    Ok((first, last))
}
async fn propose(h: &Host, request: Propose) -> Result<Value> {
    let issue_for = Issue {
        wallet_id: request.wallet_id,
        network: request.network,
        chat_id: request.chat_id,
    };
    let (state, scope, payer) = issue(h, &issue_for).await?;
    let (release_height, refund_height) = heights(
        tip(h).await?,
        request.release_height,
        request.refund_height,
        request.release_after_blocks,
        request.refund_after_blocks,
    )?;
    let policy = Policy {
        version: 1,
        escrow_id: text(&h.call("randomHex", json!([16])).await).into(),
        scope,
        payer,
        payee: request.payee,
        arbiter: request.arbiter,
        amount_sats: request.amount_sats,
        settlement_fee_sats: request.settlement_fee_sats,
        release_height,
        refund_height,
        terms: request.terms,
    };
    check_escrow(
        policy.authenticate(h).await? == Role::Payer,
        "payer required",
    )?;
    let consent = policy
        .consent(h, &wallet(&state, &issue_for.wallet_id)?, Role::Payer)
        .await?;
    register(
        h,
        issue_for.wallet_id,
        Offer {
            policy,
            consent: consent.clone(),
        },
        consent,
    )
    .await
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Accept {
    wallet_id: String,
    #[serde(deserialize_with = "packet")]
    offer: Offer,
}
async fn accept(h: &Host, request: Accept) -> Result<Value> {
    let Accept { wallet_id, offer } = request;
    offer.verify()?;
    let policy = &offer.policy;
    let state = inv::bind(h, &wallet_id, &policy.scope.network, false).await?;
    let w = wallet(&state, &wallet_id)?;
    policy.scope.bound(&w)?;
    if state["escrows"].get(&policy.escrow_id).is_some() {
        let record = Record::retained(h, &state, &policy.escrow_id).await?;
        check_escrow(
            record.wallet_id == wallet_id
                && record.offer == offer
                && record.local.role != Role::Payer,
            "different escrow already accepted",
        )?;
        return Ok(json!(record.local));
    }
    let role = policy.authenticate(h).await?;
    check_escrow(role != Role::Payer, "counterparty acceptance required")?;
    policy.verify_consent_proof(h, &offer.consent).await?;
    let consent = policy.consent(h, &w, role).await?;
    register(h, wallet_id, offer, consent).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct List {
    network: Option<String>,
    wallet_id: Option<String>,
    chat_id: Option<String>,
}
async fn list(h: &Host, filter: List) -> Result<Value> {
    let state = h.read().await;
    active(&state)?;
    check_escrow(
        filter.network.as_deref().is_none_or(|net| net == NETWORK),
        "escrow requires REGTEST",
    )?;
    let mut results = Vec::new();
    for id in ids(&state)? {
        let row = Record::retained(h, &state, id).await?;
        if filter.network.as_ref().is_none_or(|n| n == row.network())
            && filter
                .wallet_id
                .as_ref()
                .is_none_or(|id| id == &row.wallet_id)
            && filter
                .chat_id
                .as_ref()
                .is_none_or(|id| id == &row.policy().scope.chat_id)
        {
            results.push(row.summary());
        }
    }
    Ok(results.into())
}

// Snapshot and type-check nested SDK packets before unlocking the account.
// The inventory command repeats admission at its own trust boundary.
#[cfg(target_arch = "wasm32")]
pub(crate) fn admit_request(cmd: Command, request: &Value) -> Result<()> {
    let scope = |network: &str| check_escrow(network == NETWORK, "escrow requires REGTEST");
    match cmd {
        Command::EscrowParticipant => scope(&read::<Issue>(request)?.network),
        Command::OfferEscrow => scope(&read::<Propose>(request)?.network),
        Command::AcceptEscrow => scope(&read::<Accept>(request)?.offer.policy.scope.network),
        Command::Escrows => read::<List>(request)?
            .network
            .as_deref()
            .map_or(Ok(()), scope),
        Command::Escrow => read::<observe::Inspect>(request).map(drop),
        Command::PrepareEscrowFunding => read::<funding::Request>(request).map(drop),
        Command::FundEscrow => check_escrow(
            request["kind"] == "bitcoin-escrow-funding"
                && request["network"] == NETWORK
                && request["escrow"]["offer"]["policy"]["scope"]["network"] == NETWORK
                && inv::id(&request["operationId"])
                && json!(read::<funding::Accepted>(&request["escrow"])?) == request["escrow"],
            "escrow funding review required",
        ),
        Command::PrepareEscrowSettlement => read::<settlement::Prepare>(request).map(drop),
        Command::ApproveEscrowSettlement => scope(&read::<Review>(request)?.policy.scope.network),
        Command::SettleEscrow => read::<settlement::Settle>(request).map(drop),
        _ => Err(invalid()),
    }
}

pub(crate) async fn run(h: &Host, cmd: Command, input: &Value) -> Result<Value> {
    let request = &input["request"];
    let uid = &input["uid"];
    match cmd {
        Command::EscrowParticipant => Ok(json!(issue(h, &read(request)?).await?.2)),
        Command::OfferEscrow => propose(h, read(request)?).await,
        Command::AcceptEscrow => accept(h, read(request)?).await,
        Command::Escrows => list(h, read(request)?).await,
        Command::Escrow => observe::inspect(h, uid, read(request)?).await,
        Command::PrepareEscrowFunding => funding::prepare(h, uid, read(request)?).await,
        Command::PrepareEscrowSettlement => settlement::prepare(h, uid, read(request)?).await,
        Command::ApproveEscrowSettlement => settlement::approve(h, uid, &input["review"]).await,
        Command::SettleEscrow => settlement::settle(h, uid, read(request)?).await,
        _ => Err(invalid()),
    }
}
