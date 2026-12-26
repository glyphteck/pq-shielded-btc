//! Chain fences and immutable funding proofs shared by prepare, submit and recovery.
use crate::bitcoin_types::{object, KeyRef, Outpoint};
use crate::{
    bitcoin_discovery as d,
    bitcoin_inventory::{chain, check, text, Kind, Wallet},
    bitcoin_machine::Host,
    bitcoin_payment,
    bitcoin_read::{Failure, Result},
    bitcoin_retirement::{prove_conflict, source_output},
    bitcoin_transaction::MAX_SATS,
};
use serde_json::{json, Value};
use std::collections::HashMap;
pub async fn observe(h: &Host, net: &str, identity: &Value) -> Result<()> {
    chain(&h.call("identity", json!([])).await, net, Some(identity))
}
async fn checkpoint(h: &Host) -> Result<Value> {
    d::checkpoint(&h.call("checkpoint", json!([])).await)
}
pub async fn unspent(h: &Host, inputs: &[d::Coin]) -> Result<()> {
    for i in inputs {
        let out = source_output(h, i).await?;
        check(
            out.confirmed() && out.mature && !out.spent,
            "bitcoin/spent",
            "reviewed bitcoin output is unavailable",
        )?;
    }
    Ok(())
}
async fn membership(h: &Host, outputs: &[d::Coin], kind: Kind, p: &Value) -> Result<()> {
    if outputs.is_empty() {
        return Ok(());
    }
    let before = checkpoint(h).await?;
    let classified = d::classify(h, &outputs.iter().collect::<Vec<_>>()).await?;
    check(
        before == checkpoint(h).await?,
        "bitcoin/changed",
        "bitcoin chain changed during inscription classification",
    )?;
    d::funding_membership(outputs, &classified, kind, p)
}
pub async fn admit(h: &Host, outputs: &[d::Coin], kind: Kind, p: &Value) -> Result<()> {
    let before = checkpoint(h).await?;
    membership(h, outputs, kind, p).await?;
    unspent(h, outputs).await?;
    check(
        before == checkpoint(h).await?,
        "bitcoin/changed",
        "bitcoin chain changed during funding admission",
    )
}
pub(crate) struct Selected {
    pub point: Outpoint,
    pub available: bool,
    key_ref: Option<KeyRef>,
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct SourceObservation<'a> {
    value_sats: u64,
    script: &'a str,
    #[serde(default)]
    spent: Value,
    #[serde(default)]
    confirmed: Value,
    #[serde(default)]
    mature: Value,
}
pub async fn selected(
    h: &Host,
    a: &Value,
    s: &Value,
    w: &Wallet<'_>,
) -> Result<(bitcoin_payment::Candidates, Value)> {
    let net = text(&a["network"]);
    let identity = w.chain(net);
    let points = d::outpoints(&a["outpoints"])?;
    let before = checkpoint(h).await?;
    let mut outputs = Vec::new();
    let mut missing: HashMap<String, Vec<usize>> = HashMap::new();
    for group in points.chunks(4) {
        let facts = h.call("outputs", json!([group])).await;
        for (i, p) in group.iter().enumerate() {
            let o = object::<SourceObservation>(&facts[i])
                .filter(|o| {
                    (1..=MAX_SATS).contains(&o.value_sats)
                        && o.script
                            .strip_prefix("5120")
                            .is_some_and(crate::bitcoin_read::valid_hash)
                })
                .ok_or_else(|| Failure::coded("bitcoin/inputs", "bitcoin output unavailable"))?;
            missing
                .entry(o.script.into())
                .or_default()
                .push(outputs.len());
            outputs.push(Selected {
                point: p.clone(),
                available: o.spent == false && o.confirmed == true && o.mature == true,
                key_ref: None,
            });
        }
    }
    for index in 0..d::SCAN_LIMIT - d::GAP {
        for change in [0, 1] {
            let r = KeyRef {
                change,
                index: index as u32,
            };
            let address = h.call("address", json!([r])).await;
            if let Some(rows) = missing.remove(text(&address["script"])) {
                for i in rows {
                    outputs[i].key_ref = Some(r);
                }
            }
            if missing.is_empty() {
                break;
            }
        }
        if missing.is_empty() {
            break;
        }
        if index % 16 == 15 {
            h.call("yieldWork", json!([])).await;
        }
    }
    check(
        missing.is_empty(),
        "bitcoin/inputs",
        "bitcoin output is not owned by this wallet",
    )?;
    let mut candidates = outputs.iter().map(|o| {
        Ok(bitcoin_payment::Candidate {
            point: o.point.clone(),
            key_ref: Ok(o.key_ref.expect("matched ownership")),
            raw: &Value::Null,
        })
    });
    let sources = bitcoin_payment::authenticate_sources(h, &mut candidates, true).await?;
    observe(h, net, identity).await?;
    let refs = sources.inputs.iter().map(|o| o.key_ref);
    let state = d::observed_sources(h, s.clone(), &a["uid"], net, w.id, &outputs, refs).await?;
    let confirmed: Vec<_> = sources.inputs.iter().map(d::Coin::payment).collect();
    admit(h, &confirmed, Kind::Payment, &Value::Null).await?;
    observe(h, net, identity).await?;
    check(
        before == checkpoint(h).await?,
        "bitcoin/changed",
        "bitcoin chain changed during funding selection",
    )?;
    Ok((sources, state))
}
pub(crate) enum Funding {
    Unspent,
    Seen,
    Conflict(Value),
}
async fn conflicts(h: &Host, inputs: &[d::Coin], txid: &Value) -> Result<Funding> {
    let mut seen = 0;
    let mut proof = None;
    for input in inputs {
        let o = source_output(h, input).await?;
        if o.spent && &o.spending_txid != txid {
            if proof.is_none() {
                proof = Some(prove_conflict(h, input, &o, txid).await?);
            }
            continue;
        }
        check(
            o.confirmed() && o.mature,
            "bitcoin/spent",
            "reviewed bitcoin output is not mature and confirmed",
        )?;
        if o.spent {
            seen += 1;
        }
    }
    // One transaction spends all of its inputs together. Partial visibility
    // cannot justify a relay or releasing the other reservations.
    check(
        seen == 0 || seen == inputs.len(),
        "bitcoin/changed",
        "inconsistent bitcoin spending transaction",
    )?;
    Ok(match proof {
        Some(proof) => Funding::Conflict(proof),
        None if seen > 0 => Funding::Seen,
        None => Funding::Unspent,
    })
}
pub async fn reconcile(
    h: &Host,
    op: &crate::bitcoin_inventory::Operation,
    plan: &Value,
    txid: &Value,
) -> Result<Funding> {
    let inputs: Vec<_> = plan["inputs"]
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| Failure::new("bitcoin payment review required"))?
        .iter()
        .map(d::Coin::reviewed)
        .collect();
    let before = checkpoint(h).await?;
    let mut result = conflicts(h, &inputs, txid).await?;
    if matches!(result, Funding::Unspent) {
        membership(h, &inputs, op.kind, plan).await?;
        result = conflicts(h, &inputs, txid).await?;
    }
    check(
        before == checkpoint(h).await?,
        "bitcoin/changed",
        "bitcoin chain changed during funding reconciliation",
    )?;
    Ok(result)
}
