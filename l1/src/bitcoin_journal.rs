//! Durable direct-wallet reviews, reservations and exact-byte replay.
use crate::bitcoin_types::Command;
use crate::{
    bitcoin_discovery::{point, Coin},
    bitcoin_funding::{self as funding, Funding},
    bitcoin_inventory::{
        self as inv, active, check, number, operation, text, wallet, Kind, Operation, State,
    },
    bitcoin_machine::Host,
    bitcoin_payment, bitcoin_publication,
    bitcoin_read::{Failure, Result},
    bitcoin_retirement::{prove_conflict, source_output},
    bitcoin_transaction::{SignedTx, MAX_SATS},
};
use serde::Serialize;
use serde_json::{json, Value};
pub(crate) const REVIEW_MS: u64 = 15 * 60_000;
fn public(op: &Operation) -> Value {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Public<'a> {
        operation_id: &'a str,
        wallet_id: &'a Value,
        network: &'a str,
        kind: Kind,
        state: State,
        review: &'a Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        receipt: Option<&'a Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        conflict_proof: Option<&'a Value>,
    }
    json!(Public {
        operation_id: &op.id,
        wallet_id: op.wallet_id(),
        network: &op.network,
        kind: op.kind,
        state: op.state,
        review: &op.review,
        receipt: op.receipt.as_ref(),
        conflict_proof: op.conflict_proof.as_ref()
    })
}
fn kind(cmd: Command) -> Result<Kind> {
    Ok(match cmd {
        Command::FundEscrow => Kind::EscrowFunding,
        Command::PreparePublication | Command::Publish => Kind::Publication,
        Command::PrepareInscriptionTransfer | Command::SendInscriptionTransfer => {
            Kind::InscriptionTransfer
        }
        Command::PreparePayment | Command::SendPayment => Kind::Payment,
        _ => {
            return Err(Failure::coded(
                "bitcoin/input",
                "explicit operation type required",
            ))
        }
    })
}
// A host bound to a single network also scopes local reads and mutations,
// which never visit the chain provider's network guard.
fn scoped(op: &Operation, network: Option<&Value>, wallet_id: Option<&Value>) -> Result<()> {
    check(
        network.is_none_or(|net| net == &op.network),
        "bitcoin/network",
        "wrong bitcoin wallet network",
    )?;
    // A payment-only visit cannot inspect, release, resume or sign work
    // retained by a different wallet or another kind of operation.
    check(
        wallet_id.is_none_or(|id| {
            network.is_some()
                && op.kind == Kind::Payment
                && !text(id).is_empty()
                && id == op.wallet_id()
        }),
        "bitcoin/wallet",
        "wrong bitcoin payment wallet",
    )
}
fn available(s: &Value, op: &Operation, msg: &'static str) -> Result<()> {
    let r = &op.review;
    let reserved = inv::reservations(
        s,
        text(op.wallet_id()),
        &op.network,
        &r["uid"],
        &json!(op.id),
    )?;
    check(
        r["inputs"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(|i| !reserved.contains(&point(i)))),
        "bitcoin/reserved",
        msg,
    )
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Review<'a> {
    version: u8,
    uid: &'a Value,
    wallet_id: &'a Value,
    network: &'a str,
    chain: &'a Value,
    operation_id: &'a str,
    #[serde(rename = "walletPK")]
    wallet_pk: &'a Value,
    created_at: u64,
    expires_at: u64,
    fee_rate: &'a Value,
    fee_sats: u64,
    amount_sats: &'a Value,
    total_debit_sats: u64,
    destination: &'a Value,
    inputs: Vec<ReviewedInput<'a>>,
    #[serde(flatten)]
    asset: ReviewedAsset<'a>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewedInput<'a> {
    txid: &'a Value,
    output_index: &'a Value,
    value_sats: &'a Value,
}
#[derive(Serialize)]
#[serde(tag = "kind", rename_all_fields = "camelCase")]
enum ReviewedAsset<'a> {
    #[serde(rename = "bitcoin-payment")]
    Payment,
    #[serde(rename = "bitcoin-escrow-funding")]
    Escrow { escrow: &'a Value },
    #[serde(rename = "bitcoin-publication")]
    Publication {
        file: ReviewedFile<'a>,
        commit_fee_sats: u64,
        reveal_fee_sats: u64,
        postage_sats: &'a Value,
    },
    #[serde(rename = "bitcoin-inscription-transfer")]
    Transfer {
        inscription_id: &'a Value,
        inscriptions: &'a Value,
        postage_sats: &'a Value,
        topup_sats: &'a Value,
    },
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReviewedFile<'a> {
    hash: &'a Value,
    size: &'a Value,
    content_type: &'a Value,
}
fn review(op: &Operation, pack: &Value, pk: &Value, created: u64, asset: &Value) -> Result<Value> {
    let p = &pack["plan"];
    let net = &op.network;
    let id = &op.id;
    let kind = op.kind;
    let inputs = p["inputs"]
        .as_array()
        .ok_or_else(|| Failure::coded("bitcoin/package", "bitcoin review identity changed"))?;
    check(
        &p["walletPK"] == pk && &p["network"] == net && &p["operationId"] == id,
        "bitcoin/package",
        "bitcoin review identity changed",
    )?;
    let amount = number(&p["amountSats"]);
    let fee = number(&p["feeSats"]);
    let (amount, fee) = amount
        .zip(fee)
        .filter(|(a, f)| *a <= MAX_SATS && *f <= MAX_SATS)
        .ok_or_else(|| Failure::coded("bitcoin/package", "bitcoin review amount changed"))?;
    let mut r = Review {
        version: 1,
        uid: &op.review["uid"],
        wallet_id: op.wallet_id(),
        network: net,
        chain: &op.review["chain"],
        operation_id: id,
        wallet_pk: pk,
        created_at: created,
        expires_at: created + REVIEW_MS,
        fee_rate: &p["feeRate"],
        fee_sats: fee,
        amount_sats: &p["amountSats"],
        total_debit_sats: amount + fee,
        destination: &p["destination"],
        inputs: inputs
            .iter()
            .map(|i| ReviewedInput {
                txid: &i["txid"],
                output_index: &i["outputIndex"],
                value_sats: &i["valueSats"],
            })
            .collect(),
        asset: ReviewedAsset::Payment,
    };
    check(
        p["kind"]
            == if kind == Kind::InscriptionTransfer {
                "inscription-transfer"
            } else {
                "bitcoin-onchain"
            },
        "bitcoin/package",
        "bitcoin review identity changed",
    )?;
    if kind == Kind::EscrowFunding {
        r.asset = ReviewedAsset::Escrow {
            escrow: &op.review["escrow"],
        };
    } else if kind == Kind::Publication {
        let i = &pack["inscriptionPlan"];
        check(
            &i["network"] == net
                && &i["operationId"] == id
                && &i["walletPK"] == pk
                && i["feeRate"] == p["feeRate"]
                && i["fundingAddress"] == p["destination"]
                && i["fundingAmountSats"] == amount,
            "bitcoin/package",
            "bitcoin publication commit differs from its review",
        )?;
        let reveal = number(&i["revealFeeSats"])
            .filter(|n| *n <= MAX_SATS)
            .ok_or_else(|| Failure::coded("bitcoin/package", "bitcoin review amount changed"))?;
        r.fee_sats += reveal;
        r.amount_sats = &i["postageSats"];
        r.destination = &i["recipientAddress"];
        r.asset = ReviewedAsset::Publication {
            file: ReviewedFile {
                hash: &i["dataHash"],
                size: &i["bytes"],
                content_type: &i["contentType"],
            },
            commit_fee_sats: fee,
            reveal_fee_sats: reveal,
            postage_sats: r.amount_sats,
        };
    } else if kind == Kind::InscriptionTransfer {
        r.asset = ReviewedAsset::Transfer {
            inscription_id: asset,
            inscriptions: &p["inscriptions"],
            postage_sats: &p["postageSats"],
            topup_sats: &p["topupSats"],
        };
        check(
            p["inscriptions"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|i| &i["inscriptionId"] == asset))
                && p["protectedValueSats"] == p["inputs"][0]["valueSats"],
            "bitcoin/package",
            "bitcoin inscription transfer differs from its review",
        )?;
    }
    Ok(json!(r))
}
fn bind_review(op: &Operation, pack: &Value, pk: &Value) -> Result<()> {
    let r = &op.review;
    let created = number(&r["createdAt"])
        .ok_or_else(|| Failure::coded("bitcoin/package", "bitcoin review changed"))?;
    check(
        &review(op, pack, pk, created, &r["inscriptionId"])? == r,
        "bitcoin/package",
        "bitcoin package differs from its review",
    )
}
pub(crate) async fn prepare(h: &Host, k: Kind, a: &Value) -> Result<Value> {
    let key = text(&a["walletId"]);
    let net = inv::network(&a["network"])?;
    let id = if a["operationId"].is_null() || a["operationId"] == "" {
        h.call("randomHex", json!([16])).await
    } else {
        a["operationId"].clone()
    };
    check(
        inv::id(&id),
        "bitcoin/operation",
        "invalid bitcoin operation id",
    )?;
    if k == Kind::InscriptionTransfer {
        check(
            crate::bitcoin_read::inscription(text(&a["inscriptionId"])).is_some(),
            "bitcoin/inscription",
            "invalid bitcoin inscription id",
        )?;
    }
    let s = inv::bind(h, key, net, false).await?;
    let refreshed;
    let mut w = wallet(&s, key)?;
    let identity = w.chain(net).clone();
    check(
        s["operations"].get(text(&id)).is_none(),
        "bitcoin/operation",
        "bitcoin operation already exists",
    )?;
    let rate = if a["feeRate"].is_null() {
        h.call("feeRate", json!([])).await
    } else {
        a["feeRate"].clone()
    };
    let cap = if a["maxFeeSats"].is_null() {
        Some(MAX_SATS)
    } else {
        number(&a["maxFeeSats"])
    }
    .filter(|n| (1..=MAX_SATS).contains(n))
    .ok_or_else(|| Failure::coded("bitcoin/fee", "invalid bitcoin fee cap"))?;
    let pk = inv::open(h, &w, net).await;
    let mut pack = json!({});
    let mut dest = a["destination"].clone();
    let mut amount = a["amountSats"].clone();
    let mut commit_cap = cap;
    if k == Kind::Publication {
        check(
            a["dataHex"].is_string(),
            "bitcoin/bytes",
            "publication bytes must be a Uint8Array",
        )?;
        let recipient = if a["recipientAddress"].is_null() || a["recipientAddress"] == "" {
            h.call("address", json!([{"change":0,"index":0}])).await["address"].clone()
        } else {
            a["recipientAddress"].clone()
        };
        let mut p = json!({"operationId":id,"dataHex":a["dataHex"],"contentType":if a["contentType"].is_null() || a["contentType"]=="" {json!("application/octet-stream")}else{a["contentType"].clone()},"recipientAddress":recipient,"feeRate":rate});
        if !a["postageSats"].is_null() {
            p["postageSats"] = a["postageSats"].clone();
        }
        let reveal = bitcoin_publication::run(
            h,
            Command::RevealPrepare,
            &json!({"network":net,"walletPK":pk,"plan":p}),
        )
        .await?;
        let fee = number(&reveal["revealFeeSats"]).unwrap();
        check(
            fee < cap,
            "bitcoin/fee",
            "publication exceeds bitcoin fee cap",
        )?;
        commit_cap -= fee;
        dest = reveal["fundingAddress"].clone();
        amount = reveal["fundingAmountSats"].clone();
        pack["inscriptionPlan"] = reveal;
    }
    let mut input = json!({"operationId":id,"feeRate":rate,"maxFeeSats":commit_cap,"destination":dest,"amountSats":amount});
    let (coins, protected) = if k == Kind::InscriptionTransfer {
        let (source, fees) = crate::bitcoin_discovery::transfer_sources(h, &s, &w, net, a).await?;
        crate::bitcoin_transaction::require(
            (1..1000).contains(&fees.len()),
            "invalid bitcoin inscription fee candidates",
        )?;
        input["inscriptions"] = source["inscriptions"].clone();
        let rows = std::iter::once(&source).chain(&fees).collect::<Vec<_>>();
        (
            bitcoin_payment::candidates(h, &rows, true).await?,
            Some(source),
        )
    } else {
        let (coins, state) = funding::selected(h, a, &s, &w).await?;
        refreshed = state;
        w = wallet(&refreshed, key)?;
        (coins, None)
    };
    input["changeRef"] = json!({"change":1,"index":w.issued[net].change});
    pack["plan"] = json!(
        bitcoin_payment::fund(
            h,
            &json!({"network":net,"walletPK":pk}),
            &input,
            coins,
            protected.as_ref(),
        )
        .await?
    );
    h.call("closeKeys", json!([])).await;
    let mut op = Operation {
        id: text(&id).into(),
        network: net.into(),
        kind: k,
        state: State::Prepared,
        review: json!({"uid":a["uid"],"chain":identity}),
        wallet_id: Some(key.into()),
        package: None,
        file: None,
        signed: None,
        receipt: None,
        conflict_proof: None,
        extra: Default::default(),
    };
    let created = number(&h.call("now", json!([])).await)
        .ok_or_else(|| Failure::new("bitcoin clock unavailable"))?;
    if k == Kind::EscrowFunding {
        op.review["escrow"] = a["escrow"].clone();
    }
    let r = review(&op, &pack, &pk, created, &a["inscriptionId"])?;
    op.review = r.clone();
    if k == Kind::Publication {
        op.file = Some(h.call("putHex", json!([a["dataHex"]])).await);
    }
    op.package = Some(h.call("putDocument", json!([pack])).await);
    let reviewed_wallet = w.record.clone();
    let key = key.to_owned();
    let net = net.to_owned();
    h.update(None, move |mut next| {
        active(&next)?;
        let current = wallet(&next, &key)?;
        check(
            current.record == &reviewed_wallet && next["operations"].get(text(&id)).is_none(),
            "bitcoin/changed",
            "bitcoin wallet changed during preparation",
        )?;
        available(&next, &op, "bitcoin outputs already reserved")?;
        next["wallets"][&key]["issued"][&net]["change"] =
            inv::issue(current.issued[net.as_str()].change)?.into();
        if k == Kind::EscrowFunding {
            crate::bitcoin_escrow::reserve(&mut next, &op)?;
        }
        next["operations"][text(&id)] = json!(op);
        Ok(next)
    })
    .await;
    Ok(r)
}
pub(crate) struct Transactions {
    pub commit: SignedTx,
    pub reveal: Option<SignedTx>,
}
impl Transactions {
    pub fn final_tx(&self) -> &SignedTx {
        self.reveal.as_ref().unwrap_or(&self.commit)
    }
}
pub(crate) async fn signed(
    h: &Host,
    op: &Operation,
    pack: &Value,
    pk: &Value,
    sign: bool,
) -> Result<Transactions> {
    bind_review(op, pack, pk)?;
    if sign && op.kind == Kind::Publication {
        let p = &pack["inscriptionPlan"];
        check(
            h.call("blobHex", json!([op.file])).await == p["dataHex"],
            "bitcoin/package",
            "bitcoin publication bytes changed",
        )?;
        let expected = bitcoin_publication::run(
            h,
            Command::RevealPrepare,
            &json!({"network":op.network,"walletPK":pk,"plan":p}),
        )
        .await?;
        check(
            &expected == p,
            "bitcoin/package",
            "bitcoin publication differs from its review",
        )?;
    }
    let owner = json!({"network":op.network,"walletPK":pk});
    let stored = op.signed.as_ref().unwrap_or(&Value::Null);
    let commit_hex = if sign {
        None
    } else {
        Some(h.call("blobHex", json!([stored["commit"]])).await)
    };
    let (_, commit) =
        bitcoin_payment::authenticate(h, &owner, &pack["plan"], commit_hex.as_ref()).await?;
    let reveal = if op.kind == Kind::Publication {
        let p = &pack["inscriptionPlan"];
        let plan = bitcoin_publication::reviewed(h, &owner, p).await?;
        let source = plan.funding(&json!(commit.txid), &json!(commit.hex))?;
        let raw = if sign {
            None
        } else {
            Some(h.call("blobHex", json!([stored["reveal"]])).await)
        };
        Some(plan.authenticate(h, &source, raw.as_ref()).await?)
    } else {
        None
    };
    Ok(Transactions { commit, reveal })
}
fn receipt(op: &Operation, signed: &Transactions, status: &Value) -> Value {
    let r = &op.review;
    let commit = &signed.commit;
    let confirmed = status["confirmed"] == true;
    let mut result = json!({"txid":commit.txid,"feeSats":r["feeSats"],"confirmed":confirmed});
    if let Some(reveal) = signed.reveal.as_ref() {
        result["txid"] = json!(reveal.txid);
        result["commitTxid"] = json!(commit.txid);
        result["inscriptionId"] = format!("{}i0", reveal.txid).into();
        result["fileHash"] = r["file"]["hash"].clone();
        result["contentType"] = r["file"]["contentType"].clone();
    } else if op.kind == Kind::InscriptionTransfer {
        for k in ["inscriptionId", "inscriptions", "postageSats", "topupSats"] {
            result[k] = r[k].clone();
        }
        result["inscriptionOutpoint"] = format!("{}:0", commit.txid).into();
    }
    if confirmed {
        for k in ["height", "blockHash"] {
            result[k] = status[k].clone();
        }
    }
    result
}
async fn record(
    h: &Host,
    op: &Operation,
    state: State,
    receipt: Value,
    proof: Value,
    blobs: Value,
) -> Result<Operation> {
    let deposit = if state == State::Signed && op.kind == Kind::EscrowFunding {
        Some(crate::bitcoin_escrow::authorize_deposit(h, op, text(&receipt["txid"])).await?)
    } else {
        None
    };
    let reviewed = op.clone();
    let id = &op.id;
    let uid = &op.review["uid"];
    let saved = h
        .update_at(None, move |mut next, now| {
            active(&next)?;
            let id = &reviewed.id;
            let mut current = operation(&next, id, &reviewed.review["uid"])?;
            if state == State::Signed {
                check(
                    current.state == State::Prepared
                        && current == reviewed
                        && number(&current.review["expiresAt"]).is_some_and(|n| n > now),
                    "bitcoin/review",
                    "bitcoin review changed",
                )?;
                available(&next, &current, "bitcoin outputs already reserved")?;
                if let Some(deposit) = &deposit {
                    deposit.pin(&mut next)?;
                }
            } else {
                check(
                    current == reviewed,
                    "bitcoin/changed",
                    "bitcoin operation changed during reconciliation",
                )?;
                if state == State::Pending {
                    available(&next, &current, "bitcoin outputs are reserved")?;
                }
            }
            current.state = state;
            current.receipt = Some(receipt.clone());
            if !blobs.is_null() {
                current.signed = Some(blobs.clone());
            }
            current.conflict_proof = (!proof.is_null()).then(|| proof.clone());
            next["operations"][id] = json!(current);
            Ok(next)
        })
        .await;
    operation(&saved, id, uid)
}
// Status and raw bytes are separate reads. Check the block after both, before
// using a confirmation to release inputs, continue a reveal or retire custody.
pub(crate) async fn canonical(h: &Host, status: &Value) -> Result<()> {
    let block = crate::bitcoin_discovery::checkpoint(status)?;
    check(
        h.call("blockHash", json!([block["height"]])).await == block["blockHash"],
        "bitcoin/changed",
        "bitcoin transaction confirmation changed",
    )
}
pub(crate) async fn observed(h: &Host, tx: &SignedTx, mismatch: &'static str) -> Result<Value> {
    let status = h.call("transactionStatus", json!([tx.txid])).await;
    if !status.is_null() {
        check(
            status["confirmed"].is_boolean(),
            "bitcoin/changed",
            "invalid bitcoin transaction status",
        )?;
        check(
            h.call("rawTransaction", json!([tx.txid])).await == tx.hex,
            "bitcoin/witness",
            mismatch,
        )?;
        if status["confirmed"] == true {
            canonical(h, &status).await?;
        }
    }
    Ok(status)
}
pub(crate) async fn broadcast(h: &Host, tx: &SignedTx, reveal: bool) -> Result<()> {
    let reply = h.call("broadcastAttempt", json!([tx.hex])).await;
    if reply.get("txid").is_some_and(|id| id == &tx.txid) {
        return Ok(());
    }
    let mismatch = if reveal {
        "bitcoin reveal bytes changed"
    } else {
        "bitcoin commit bytes changed"
    };
    if observed(h, tx, mismatch).await?.is_null() {
        if reply.get("txid").is_none() {
            h.call("throwBroadcastError", json!([])).await;
        }
        return Err(Failure::coded(
            "bitcoin/broadcast",
            if reveal {
                "bitcoin reveal id changed"
            } else {
                "bitcoin broadcast id changed"
            },
        ));
    }
    Ok(())
}
async fn verify_seen(h: &Host, tx: &SignedTx) -> Result<()> {
    // An output can become spent after the first status read. Its spender id
    // alone proves neither the witness nor that a relay is still needed.
    check(
        !observed(h, tx, "published bitcoin bytes changed")
            .await?
            .is_null(),
        "bitcoin/changed",
        "bitcoin spender unavailable",
    )
}
async fn resume(h: &Host, mut op: Operation, pk: &Value) -> Result<Value> {
    let pack = h.call("readDocument", json!([op.package])).await;
    let txs = signed(h, &op, &pack, pk, false).await?;
    h.call("closeKeys", json!([])).await;
    let commit = &txs.commit;
    let final_tx = txs.final_tx();
    if op.kind == Kind::EscrowFunding {
        crate::bitcoin_escrow::verify_resume(h, &op, &commit.txid).await?;
    }
    let observation = observed(h, final_tx, "published bitcoin bytes changed").await;
    if let Some(status) = observation.as_ref().ok().filter(|s| s["confirmed"] == true) {
        funding::observe(h, &op.network, &op.review["chain"]).await?;
        return Ok(public(
            &record(
                h,
                &op,
                State::Confirmed,
                receipt(&op, &txs, status),
                Value::Null,
                Value::Null,
            )
            .await?,
        ));
    }
    // Even a previously finalized operation needs its reservations back on
    // contradictory evidence. Only explicit absence can authorize replay.
    let unconfirmed = receipt(&op, &txs, &Value::Null);
    op = record(
        h,
        &op,
        State::Pending,
        unconfirmed.clone(),
        Value::Null,
        Value::Null,
    )
    .await?;
    if observation?.is_null() {
        let net = &op.network;
        let identity = &op.review["chain"];
        let commit_seen = txs.reveal.is_some()
            && !observed(h, commit, "bitcoin commit bytes changed")
                .await?
                .is_null();
        if !commit_seen {
            funding::observe(h, net, identity).await?;
            let funds = funding::reconcile(h, &op, &pack["plan"], &json!(commit.txid)).await?;
            funding::observe(h, net, identity).await?;
            match funds {
                Funding::Unspent => broadcast(h, commit, false).await?,
                Funding::Seen => verify_seen(h, commit).await?,
                Funding::Conflict(proof) => {
                    return Ok(public(
                        &record(h, &op, State::Conflicted, unconfirmed, proof, Value::Null).await?,
                    ))
                }
            }
        }
        if let Some(reveal) = txs.reveal.as_ref() {
            let i = &pack["inscriptionPlan"];
            let source = json!({"txid":commit.txid,"outputIndex":0,"valueSats":i["fundingAmountSats"],"script":i["fundingScript"]});
            let source = Coin::reviewed(&source);
            let output = source_output(h, &source).await?;
            if output.spent && output.spending_txid != reveal.txid {
                let proof = prove_conflict(h, &source, &output, &json!(reveal.txid)).await?;
                funding::observe(h, net, identity).await?;
                return Ok(public(
                    &record(h, &op, State::Conflicted, unconfirmed, proof, Value::Null).await?,
                ));
            }
            funding::observe(h, net, identity).await?;
            if output.spent {
                verify_seen(h, reveal).await?;
            } else {
                broadcast(h, reveal, true).await?;
            }
        }
    }
    Ok(public(&op))
}
pub async fn run(h: &Host, cmd: Command, a: &Value) -> Result<Value> {
    if matches!(
        cmd,
        Command::PreparePayment | Command::PrepareInscriptionTransfer | Command::PreparePublication
    ) {
        let mut request = a["request"].clone();
        check(
            request.is_object(),
            "bitcoin/input",
            "bitcoin operation input required",
        )?;
        request["uid"] = a["uid"].clone();
        return prepare(h, kind(cmd)?, &request).await;
    }
    let uid = &a["uid"];
    let id = text(&a["operationId"]);
    if cmd == Command::CancelOperation {
        let key = id.to_owned();
        let user = uid.clone();
        let network = a.get("network").cloned();
        let wallet_id = a.get("walletId").cloned();
        let s = h
            .update(None, move |mut next| {
                active(&next)?;
                let op = operation(&next, &key, &user)?;
                scoped(&op, network.as_ref(), wallet_id.as_ref())?;
                check(
                    op.state == State::Prepared,
                    "bitcoin/pending",
                    "signed bitcoin work cannot be cancelled",
                )?;
                next["operations"][&key]["state"] = json!(State::Cancelled);
                Ok(next)
            })
            .await;
        return Ok(public(&operation(&s, id, uid)?));
    }
    if cmd == Command::Operations && a.get("network").is_some() {
        inv::network(&a["network"])?;
    }
    let s = h.read().await;
    active(&s)?;
    if cmd == Command::Operations {
        let mut rows = Vec::new();
        for id in inv::keys(&s, "operations")? {
            let op = operation(&s, id, uid)?;
            if (text(&a["walletId"]).is_empty() || &a["walletId"] == op.wallet_id())
                && (a["network"].is_null() || a["network"] == op.network)
            {
                rows.push(public(&op));
            }
        }
        return Ok(rows.into());
    }
    let submit = !matches!(cmd, Command::Operation | Command::Resume);
    let id = if submit {
        text(&a["review"]["operationId"])
    } else {
        id
    };
    let op = operation(&s, id, uid)?;
    scoped(&op, a.get("network"), a.get("walletId"))?;
    if cmd == Command::Operation {
        return Ok(public(&op));
    }
    if submit {
        check(
            op.kind == kind(cmd)? && a["review"] == op.review,
            "bitcoin/review",
            "bitcoin review changed",
        )?;
        if op.state.resumable() {
            return Ok(h.call("resume", json!([id])).await);
        }
        let now = h.call("now", json!([])).await;
        check(
            op.state == State::Prepared && number(&op.review["expiresAt"]) > number(&now),
            "bitcoin/review",
            "bitcoin review expired",
        )?;
    } else {
        check(
            op.state.resumable(),
            "bitcoin/approval",
            "publish the exact prepared review first",
        )?;
    }
    let net = &op.network;
    let w = wallet(&s, text(op.wallet_id()))?;
    h.call("useChain", json!([net])).await;
    funding::observe(h, net, &op.review["chain"]).await?;
    let pk = inv::open(h, &w, net).await;
    if !submit {
        return resume(h, op, &pk).await;
    }
    let pack = h.call("readDocument", json!([op.package])).await;
    bind_review(&op, &pack, &pk)?;
    let inputs: Vec<_> = pack["plan"]["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(Coin::reviewed)
        .collect();
    funding::unspent(h, &inputs).await?;
    funding::observe(h, net, &op.review["chain"]).await?;
    funding::admit(h, &inputs, op.kind, &pack["plan"]).await?;
    if op.kind == Kind::EscrowFunding {
        crate::bitcoin_escrow::admit_funding(h, &op).await?;
    }
    let txs = signed(h, &op, &pack, &pk, true).await?;
    h.call("closeKeys", json!([])).await;
    let mut blobs = json!({});
    blobs["commit"] = h.call("putHex", json!([txs.commit.hex])).await;
    if let Some(reveal) = &txs.reveal {
        blobs["reveal"] = h.call("putHex", json!([reveal.hex])).await;
    }
    record(
        h,
        &op,
        State::Signed,
        receipt(&op, &txs, &Value::Null),
        Value::Null,
        blobs,
    )
    .await?;
    Ok(h.call("resume", json!([id])).await)
}
