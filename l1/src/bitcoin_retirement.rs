//! Retiring custody binds the reviewed revision, both networks and final chain evidence.
use crate::bitcoin_discovery::{point, scan, Coin};
use crate::bitcoin_inventory::{
    active, bind, chain, check, conflict, hash, keys, number, open, operation, text, valid_id,
    wallet, Kind, Operation, State, NETWORKS,
};
use crate::bitcoin_journal::{canonical, observed, signed};
use crate::bitcoin_machine::Host;
use crate::bitcoin_read::{Failure, Result};
use crate::bitcoin_types::object;
use crate::bitcoin_types::Command;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Phase {
    Preparing,
    Dispatched,
}
#[derive(PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Lease {
    token: String,
    source_revision: u64,
    revision: u64,
    #[serde(deserialize_with = "crate::bitcoin_types::word")]
    phase: Phase,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Retirement<'a> {
    token: &'a str,
    attempt_id: &'a str,
    source_revision: u64,
    #[serde(deserialize_with = "crate::bitcoin_types::word")]
    phase: Phase,
}
fn changed() -> Failure {
    Failure::coded("bitcoin/retiring", "bitcoin retirement authority changed")
}
fn saved(s: &Value) -> Result<Lease> {
    let revision = number(&s["revision"]).ok_or_else(changed)?;
    let r = object::<Retirement>(&s["retirement"])
        .filter(|r| {
            s["status"] == "retiring"
                && valid_id(r.token)
                && valid_id(r.attempt_id)
                && r.source_revision < revision
        })
        .ok_or_else(changed)?;
    Ok(Lease {
        token: r.token.into(),
        source_revision: r.source_revision,
        phase: r.phase,
        revision,
    })
}
fn authority(state: &Value, lease: &Lease) -> Result<()> {
    if &saved(state)? == lease {
        Ok(())
    } else {
        Err(changed())
    }
}
fn operations(
    s: &Value,
    uid: &Value,
    burn: Option<&str>,
    committing: bool,
) -> Result<Vec<Operation>> {
    let mut finalized = Vec::new();
    if let Some(key) = burn {
        wallet(s, key)?;
    } else {
        for k in keys(s, "wallets")? {
            wallet(s, k)?;
        }
    }
    for key in keys(s, "operations")? {
        let op = operation(s, key, uid)?;
        if burn.is_some_and(|id| op.wallet_id() != id) {
            continue;
        }
        let message = match (burn, committing) {
            (None, _) => "finish pending bitcoin work before deleting wallets",
            (_, true) => "bitcoin work is pending",
            _ => "finish pending bitcoin work before burning this wallet",
        };
        check(!op.state.pending(), "bitcoin/pending", message)?;
        if matches!(op.state, State::Confirmed | State::Conflicted) {
            finalized.push(op);
        }
    }
    Ok(finalized)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OutputStatus {
    pub spent: bool,
    pub mature: bool,
    #[serde(default)]
    confirmed: Value,
    #[serde(default)]
    pub spending_txid: Value,
    #[serde(default)]
    value_sats: Value,
    #[serde(default)]
    script: Value,
}
impl OutputStatus {
    pub fn confirmed(&self) -> bool {
        self.confirmed == true
    }
}
pub(crate) async fn source_output(h: &Host, input: &Coin) -> Result<OutputStatus> {
    let observed = h
        .call("output", json!([input.txid, input.output_index]))
        .await;
    object::<OutputStatus>(&observed)
        .filter(|o| o.value_sats == input.value_sats && o.script == input.script)
        .ok_or_else(|| Failure::coded("bitcoin/spent", "reviewed bitcoin output is unavailable"))
}
pub(crate) async fn prove_conflict(
    h: &Host,
    input: &Coin,
    output: &OutputStatus,
    expected: &Value,
) -> Result<Value> {
    let spender = &output.spending_txid;
    check(
        output.spent && hash(spender) && spender != expected,
        "bitcoin/spent",
        "competing bitcoin spender is unavailable",
    )?;
    let status = h.call("transactionStatus", json!([spender])).await;
    check(
        status["confirmed"] == true,
        "bitcoin/spent",
        "competing bitcoin spend is not confirmed",
    )?;
    let wire = h.call("rawTransaction", json!([spender])).await;
    let parsed = crate::bitcoin_payment::spends(&json!({"hex":wire,"source":input}))?;
    check(
        &parsed["txid"] == spender && parsed["spends"] == true,
        "bitcoin/conflict",
        "bitcoin competing transaction does not spend the reviewed output",
    )?;

    let proof = json!({"sourceOutpoint":{"txid":input.txid,"outputIndex":input.output_index},
            "spendingTxid":spender,"height":status["height"],"blockHash":status["blockHash"]});
    conflict(&proof)?;
    canonical(h, &status).await?;
    Ok(proof)
}
async fn verify_finalized(h: &Host, op: &Operation, pk: &Value) -> Result<()> {
    let pack = h.call("readDocument", json!([op.package])).await;
    let plan = &pack["plan"];
    let signed = signed(h, op, &pack, pk, false).await?;
    let final_tx = signed.final_tx();
    let txid = &final_tx.txid;
    let commit = &signed.commit;
    if op.state == State::Conflicted {
        let proof = op.conflict_proof.as_ref().unwrap_or(&Value::Null);
        conflict(proof)?;
        let source = &proof["sourceOutpoint"];
        let input = plan["inputs"]
            .as_array()
            .and_then(|rows| rows.iter().find(|i| point(i) == point(source)));
        let (input, expected) = if let Some(input) = input {
            (input.clone(), &commit.txid)
        } else if op.kind == Kind::Publication
            && source["txid"] == commit.txid
            && source["outputIndex"] == 0
        {
            (
                json!({"txid":commit.txid,"outputIndex":0,"valueSats":pack["inscriptionPlan"]["fundingAmountSats"],"script":pack["inscriptionPlan"]["fundingScript"]}),
                txid,
            )
        } else {
            return Err(Failure::coded(
                "bitcoin/conflict",
                "bitcoin conflict proof is outside this operation",
            ));
        };
        let input = Coin::reviewed(&input);
        let output = source_output(h, &input).await?;
        check(
            output.spending_txid == proof["spendingTxid"]
                && &prove_conflict(h, &input, &output, &json!(expected)).await? == proof,
            "bitcoin/pending",
            "bitcoin conflict must be reconciled before deleting wallets",
        )
    } else {
        let receipt = op.receipt.as_ref().unwrap_or(&Value::Null);
        check(
            receipt["confirmed"] == true && &receipt["txid"] == txid,
            "bitcoin/operation",
            "bitcoin confirmation receipt changed",
        )?;
        let status = observed(h, final_tx, "published bitcoin bytes changed").await?;
        check(
            status["confirmed"] == true
                && status["height"] == receipt["height"]
                && status["blockHash"] == receipt["blockHash"],
            "bitcoin/pending",
            "bitcoin confirmations must be reconciled before deleting wallets",
        )
    }
}
async fn inspect(h: &Host, a: &Value, burn: bool) -> Result<Value> {
    let key = text(&a["walletId"]);
    let uid = &a["uid"];
    let mut s = h.read().await;
    if burn {
        active(&s)?;
        operations(&s, uid, Some(key), false)?;
    }
    if s["status"] != "retiring" {
        let ids = if burn {
            vec![key.to_owned()]
        } else {
            keys(&s, "wallets")?.cloned().collect()
        };
        for id in ids {
            for net in NETWORKS {
                bind(h, &id, net, false).await?;
            }
        }
        s = h.read().await;
    }
    let lease = match a.get("retirement").filter(|v| !v.is_null()) {
        Some(r) => Some(object::<Lease>(r).ok_or_else(changed)?),
        None if !burn && s["status"] == "retiring" => Some(saved(&s)?),
        _ => None,
    };
    if let Some(r) = &lease {
        authority(&s, r)?;
    } else {
        active(&s)?;
    }
    let ops = operations(&s, uid, burn.then_some(key), false)?;
    let ids = if burn {
        vec![key]
    } else {
        keys(&s, "wallets")?.map(String::as_str).collect()
    };
    let mut wallets = Vec::new();
    let mut has_funds = false;
    for id in ids {
        let w = wallet(&s, id)?;
        for net in NETWORKS {
            let expected = w.chains.get(net).ok_or_else(|| {
                Failure::coded("bitcoin/chain", "bitcoin inventory requires a bound chain")
            })?;
            h.call("useChain", json!([net])).await;
            chain(&h.call("identity", json!([])).await, net, Some(expected))?;
            let pk = open(h, &w, net).await;
            for op in ops
                .iter()
                .filter(|op| op.wallet_id() == id && op.network == net)
            {
                verify_finalized(h, op, &pk).await?;
            }
            crate::bitcoin_escrow::retire(h, &s, &w, net, uid).await?;
            let observed = scan(h, &w, net).await?;
            h.call("closeKeys", json!([])).await;
            chain(&h.call("identity", json!([])).await, net, Some(expected))?;
            check(
                observed.settled,
                "bitcoin/pending",
                if burn {
                    "bitcoin mempool activity must settle before burning this wallet"
                } else {
                    "bitcoin mempool activity must settle before deleting wallets"
                },
            )?;
            if burn {
                check(
                    observed.outputs.is_empty(),
                    "bitcoin/nonempty",
                    "empty bitcoin wallet required",
                )?;
            } else {
                let mut sats = 0u128;
                for o in observed.outputs {
                    sats += u128::from(o.sats()?);
                }
                has_funds |= sats != 0;
                wallets.push(json!({"id":id,"network":net,"walletPK":pk,"balanceSats":sats.to_string(),"tokenBalances":[]}));
            }
        }
    }
    if burn {
        let reviewed = wallet(&s, key)?.record.clone();
        let uid = uid.clone();
        let id = key.to_owned();
        h.update(number(&s["revision"]), move |mut next| {
            active(&next)?;
            check(
                wallet(&next, &id)?.record == &reviewed,
                "bitcoin/changed",
                "bitcoin wallet changed during burn",
            )?;
            operations(&next, &uid, Some(&id), true)?;
            next["wallets"].as_object_mut().unwrap().remove(&id);
            next["operations"]
                .as_object_mut()
                .unwrap()
                .retain(|_, op| op["walletId"] != id);
            if let Some(rows) = next["escrows"].as_object_mut() {
                rows.retain(|_, record| record["walletId"] != id);
            }
            Ok(next)
        })
        .await;
        Ok(json!({"walletId":key,"burned":true}))
    } else {
        let current = h.read().await;
        check(
            current["revision"] == s["revision"],
            "bitcoin/changed",
            "bitcoin inventory changed during inspection",
        )?;
        if let Some(r) = &lease {
            authority(&current, r)?;
        } else {
            active(&current)?;
        }
        Ok(
            json!({"wallets":wallets,"hasFunds":has_funds,"revision":lease.as_ref().map_or_else(|| s["revision"].clone(), |r| r.source_revision.into())}),
        )
    }
}
pub(crate) async fn run(h: &Host, cmd: Command, a: &Value) -> Result<Value> {
    match cmd {
        Command::BurnWallet | Command::InspectForDeletion => {
            inspect(h, a, cmd == Command::BurnWallet).await
        }
        Command::PrepareRetirement => {
            let expected = number(&a["expectedRevision"]).ok_or_else(|| {
                Failure::coded("bitcoin/review", "review bitcoin wallets before retirement")
            })?;
            let state = h.read().await;
            let existing = (state["status"] == "retiring")
                .then(|| saved(&state))
                .transpose()?;
            let created = existing.is_none();
            let (token, revision) = if let Some(r) = &existing {
                check(
                    r.source_revision == expected,
                    "bitcoin/changed",
                    "bitcoin retirement review changed",
                )?;
                (json!(r.token), Some(r.revision))
            } else {
                (h.call("randomHex", json!([16])).await, Some(expected))
            };
            let attempt = h.call("randomHex", json!([16])).await;
            let now = h.call("now", json!([])).await;
            let uid = a["uid"].clone();
            let state = h.update(revision,move |mut next| {
                if let Some(r) = &existing { authority(&next,r)?; } else { active(&next)?; }
                operations(&next,&uid,None,false)?;
                for key in keys(&next,"wallets")? { for net in NETWORKS {
                    check(next["wallets"][key]["chains"].get(net).is_some(),"bitcoin/chain","review bitcoin chain inventory before retirement")?;
                }}
                let r = existing.as_ref();
                next["retirement"] = json!({"token":token,"attemptId":attempt,"sourceRevision":r.map_or_else(|| next["revision"].clone(), |r| json!(r.source_revision)),
                    "phase":r.map_or(Phase::Preparing, |r| r.phase),"createdAt":if created { &now } else { &next["retirement"]["createdAt"] }});
                next["status"] = "retiring".into(); Ok(next)
            }).await;
            Ok(json!({"retirement":saved(&state)?,"created":created}))
        }
        Command::ReleaseRetirement
        | Command::CancelRetirement
        | Command::MarkRetirementDispatched => {
            let dispatch = cmd == Command::MarkRetirementDispatched;
            let r = if cmd == Command::CancelRetirement {
                let state = h.read().await;
                if state["status"] != "retiring" {
                    active(&state)?;
                    return Ok(json!({"cancelled":false}));
                }
                json!(saved(&state)?)
            } else {
                a["retirement"].clone()
            };
            if r.get("revision").is_some() && number(&r["revision"]).is_none() {
                return Err(Failure::coded(
                    "BITCOIN_STORE_INVALID",
                    "bitcoin manifest expected revision is invalid",
                ));
            }
            let state = h
                .update(number(&r["revision"]), move |mut next| {
                    let lease = object::<Lease>(&r).ok_or_else(changed)?;
                    authority(&next, &lease)?;
                    if dispatch {
                        next["retirement"]["phase"] = "dispatched".into();
                    } else {
                        check(
                            next["retirement"]["phase"] == "preparing",
                            "bitcoin/retiring",
                            "dispatched bitcoin retirement cannot be cancelled",
                        )?;
                        let fields = next.as_object_mut().unwrap();
                        fields.remove("status");
                        fields.remove("retirement");
                    }
                    Ok(next)
                })
                .await;
            if dispatch {
                Ok(json!(saved(&state)?))
            } else if cmd == Command::CancelRetirement {
                Ok(json!({"cancelled":true}))
            } else {
                Ok(Value::Null)
            }
        }
        _ => Err(Failure::new("unknown bitcoin inventory command")),
    }
}
