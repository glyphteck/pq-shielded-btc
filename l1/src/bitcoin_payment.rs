//! Authenticate selected prevouts and fund the reviewed output from a deterministic prefix.
use crate::bitcoin_types::Command;
use crate::{
    bitcoin_discovery::{destination_amount, dust_minimum, point},
    bitcoin_inventory::{id, number, text, text_length},
    bitcoin_machine::Host,
    bitcoin_read::{Failure, Result},
    bitcoin_transaction::*,
    bitcoin_types::{Inscription, KeyRef, Outpoint, PaymentInput, PaymentOutput},
    bitcoin_wire,
};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
// One source body per txid until the final selected inputs must be serialized.
pub(crate) struct Candidates {
    pub inputs: Vec<PaymentInput>,
    transactions: HashMap<String, String>,
    from_chain: bool,
}
impl Candidates {
    fn attach_sources(&self, inputs: &mut [PaymentInput]) -> Result<()> {
        let mut size = 0;
        for i in inputs {
            let wire = &self.transactions[&i.point.txid];
            size += wire.len();
            if self.from_chain {
                crate::bitcoin_inventory::check(
                    size <= crate::bitcoin_store::DOCUMENT_LIMIT,
                    "bitcoin/package",
                    "bitcoin operation package exceeds its size bound",
                )?;
            }
            i.raw_transaction = Some(wire.clone());
        }
        Ok(())
    }
}
pub(crate) struct Candidate<'a> {
    pub point: Outpoint,
    // Report a bad key reference only after authenticating the previous transaction.
    pub key_ref: Result<KeyRef>,
    pub raw: &'a Value,
}
pub(crate) async fn candidates(h: &Host, rows: &[&Value], from_chain: bool) -> Result<Candidates> {
    let mut sources = rows.iter().map(|row| {
        Ok(Candidate {
            point: Outpoint::parse(row)
                .ok_or_else(|| Failure::new("invalid bitcoin input source"))?,
            key_ref: row
                .get("keyRef")
                .map(KeyRef::parse)
                .transpose()
                .map(Option::unwrap_or_default),
            raw: &row["rawTransaction"],
        })
    });
    authenticate_sources(h, &mut sources, from_chain).await
}
pub(crate) async fn authenticate_sources<'a>(
    h: &Host,
    rows: &mut dyn ExactSizeIterator<Item = Result<Candidate<'a>>>,
    from_chain: bool,
) -> Result<Candidates> {
    require(
        (1..=1000).contains(&rows.len()),
        "invalid bitcoin input candidates",
    )?;
    let mut seen = HashSet::new();
    let mut transactions: HashMap<String, String> = HashMap::new();
    let mut decoded: HashMap<String, Vec<(u64, String)>> = HashMap::new();
    let mut size = 0;
    let mut inputs = Vec::new();
    for candidate in rows {
        let Candidate {
            point,
            key_ref,
            raw,
        } = candidate?;
        require(seen.insert(point.clone()), "duplicate bitcoin input")?;
        let id = &point.txid;
        if let Some(saved) = transactions.get(id) {
            require(
                from_chain || Some(saved.as_str()) == raw.as_str(),
                "bitcoin input transaction bytes changed",
            )?;
        } else {
            let raw = if from_chain {
                h.call("rawTransaction", json!([id])).await
            } else {
                raw.clone()
            };
            let data = bytes(&raw, 4_000_000, "invalid bitcoin input source").map_err(|error| {
                if from_chain {
                    Failure::coded("bitcoin/inputs", "invalid bitcoin input source")
                } else {
                    error
                }
            })?;
            size += data.len();
            if size > 16_000_000 {
                let msg = "bitcoin input source budget exceeded";
                return Err(if from_chain {
                    Failure::coded("bitcoin/inputs", msg)
                } else {
                    Failure::new(msg)
                });
            }
            let tx = bitcoin_wire::transaction(&data, false).map_err(Failure::new)?;
            require(tx.txid() == *id, "bitcoin input transaction id mismatch")?;
            decoded.insert(
                id.clone(),
                tx.outputs.iter().map(|(v, s)| (*v, hex(s))).collect(),
            );
            transactions.insert(
                id.clone(),
                match raw {
                    Value::String(hex) => hex,
                    _ => unreachable!(),
                },
            );
        }
        let index = point.output_index as usize;
        let (amount, script) = decoded[id]
            .get(index)
            .ok_or_else(|| Failure::new("bitcoin input output unavailable"))?;
        let r = key_ref?;
        let owned = h.call("address", json!([r])).await;
        require(
            owned["script"] == *script,
            "bitcoin input is not owned by this wallet key",
        )?;
        require(
            *amount > 0 && *amount <= MAX_SATS,
            "invalid bitcoin input amount",
        )?;
        inputs.push(PaymentInput {
            point,
            key_ref: r,
            script: script.clone(),
            value_sats: *amount,
            raw_transaction: None,
        });
    }
    inputs.sort_by(|a, b| {
        b.value_sats
            .cmp(&a.value_sats)
            .then_with(|| a.point.txid.cmp(&b.point.txid))
            .then_with(|| a.point.output_index.cmp(&b.point.output_index))
    });
    Ok(Candidates {
        inputs,
        transactions,
        from_chain,
    })
}
fn metadata(items: &Value, amount: u64) -> Result<()> {
    let rows = items
        .as_array()
        .filter(|a| (1..=10_000).contains(&a.len()))
        .ok_or_else(|| Failure::new("bitcoin inscription metadata required"))?;
    let mut seen = HashSet::new();
    for r in rows {
        require(
            Inscription::location(r, Some(amount)).is_some_and(|item| {
                item.content_type
                    .as_deref()
                    .is_none_or(|s| text_length(s) <= 1024)
                    && seen.insert(item.inscription_id)
            }),
            "invalid bitcoin inscription metadata",
        )?;
    }
    Ok(())
}
fn fee(weight: usize, rate: f64) -> Result<u64> {
    let n = (weight.div_ceil(4) as f64 * rate).ceil();
    require(
        n >= 1. && n <= MAX_SATS as f64,
        "invalid bitcoin payment fee",
    )?;
    Ok(n as u64)
}
async fn prepare<'a>(
    h: &Host,
    owner: &'a Value,
    a: &'a Value,
    transfer: bool,
    rebuild: bool,
) -> Result<PaymentPlan<'a>> {
    let rows: Vec<&Value> = if rebuild {
        a["inputs"]
            .as_array()
            .ok_or_else(|| Failure::new("bitcoin payment review required"))?
            .iter()
            .collect()
    } else if transfer {
        let fees = a["feeUtxos"]
            .as_array()
            .filter(|r| (1..1000).contains(&r.len()))
            .ok_or_else(|| Failure::new("invalid bitcoin inscription fee candidates"))?;
        std::iter::once(&a["inscriptionUtxo"]).chain(fees).collect()
    } else {
        a["utxos"].as_array().into_iter().flatten().collect()
    };
    let admitted = candidates(h, &rows, false).await?;
    let protected = if transfer {
        rows.first().copied()
    } else {
        None
    };
    fund(h, owner, a, admitted, protected).await
}
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PaymentPlan<'a> {
    kind: &'static str,
    state: &'static str,
    network: &'a Value,
    #[serde(rename = "walletPK")]
    wallet_pk: &'a Value,
    operation_id: &'a str,
    destination: String,
    amount_sats: u64,
    fee_rate: &'a Value,
    max_fee_sats: u64,
    change_ref: KeyRef,
    inputs: Vec<PaymentInput>,
    outputs: Vec<PaymentOutput>,
    input_sats: u64,
    fee_sats: u64,
    change_sats: u64,
    vbytes: usize,
    #[serde(flatten)]
    transfer: Option<Transfer<'a>>,
}
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Transfer<'a> {
    protected_value_sats: u64,
    postage_sats: u64,
    topup_sats: u64,
    inscriptions: &'a Value,
}
pub(crate) async fn fund<'a>(
    h: &Host,
    owner: &'a Value,
    a: &'a Value,
    mut admitted: Candidates,
    protected: Option<&Value>,
) -> Result<PaymentPlan<'a>> {
    require(
        id(&a["operationId"]),
        "invalid bitcoin payment operation id",
    )?;
    let rate = a["feeRate"]
        .as_f64()
        .filter(|n| *n > 0.)
        .ok_or_else(|| Failure::new("invalid bitcoin payment fee rate"))?;
    let cap = number(&a["maxFeeSats"])
        .filter(|n| (1..=MAX_SATS).contains(n))
        .ok_or_else(|| Failure::new("invalid bitcoin payment fee cap"))?;
    let mut available = std::mem::take(&mut admitted.inputs);
    let transfer = protected.is_some();
    let mut inputs = Vec::new();
    let mut amount = if let Some(source) = protected {
        require(
            available.len() > 1,
            "invalid bitcoin inscription fee candidates",
        )?;
        let i = available
            .iter()
            .position(|x| x.point.to_string() == point(source))
            .unwrap();
        let source = available.remove(i);
        let n = source.value_sats;
        metadata(&a["inscriptions"], n)?;
        inputs.push(source);
        n
    } else {
        number(&a["amountSats"])
            .filter(|n| (1..=MAX_SATS).contains(n))
            .ok_or_else(|| Failure::new("invalid bitcoin payment amount"))?
    };
    require(
        a["destination"]
            .as_str()
            .is_some_and(|s| !s.is_empty() && s.len() <= 100),
        "bitcoin payment destination required",
    )?;
    let target =
        crate::bitcoin_address::destination(text(&owner["network"]), text(&a["destination"]))?;
    let mut sum = if transfer { amount } else { 0 };
    amount = destination_amount(
        &json!({"scriptType":target.kind,"inscribed":transfer,"amountSats":amount}),
    )?
    .as_u64()
    .unwrap();
    let change_ref = KeyRef::parse(&a["changeRef"])?;
    let change = h.call("address", json!([change_ref])).await;
    let protected_value = sum;
    let floor = dust_minimum("tr")?;
    let script_len = target.script.len() / 2;
    let mut exceeded = false;
    for input in available {
        sum += input.value_sats;
        inputs.push(input);
        require(sum <= MAX_SATS, "invalid bitcoin input total")?;
        let n = inputs.len();
        let with_change = weight(n, &[script_len, 34], 66 * n);
        let change_fee = fee(with_change, rate)?;
        let mut outputs = vec![PaymentOutput {
            address: target.address.clone(),
            script: target.script.clone(),
            amount_sats: amount,
            change: false,
        }];
        let (w, f, change_sats) = if with_change <= MAX_WEIGHT && sum >= amount + change_fee + floor
        {
            let rest = sum - amount - change_fee;
            outputs.push(PaymentOutput {
                address: text(&change["address"]).into(),
                script: text(&change["script"]).into(),
                amount_sats: rest,
                change: true,
            });
            (with_change, change_fee, rest)
        } else {
            let w = weight(n, &[script_len], 66 * n);
            require(w <= MAX_WEIGHT, "bitcoin payment exceeds relay weight")?;
            if sum < amount + fee(w, rate)? {
                continue;
            }
            (w, sum - amount, 0)
        };
        if f > cap {
            exceeded = true;
            continue;
        }
        admitted.attach_sources(&mut inputs)?;
        return Ok(PaymentPlan {
            kind: if transfer {
                "inscription-transfer"
            } else {
                "bitcoin-onchain"
            },
            state: "prepared",
            network: &owner["network"],
            wallet_pk: &owner["walletPK"],
            operation_id: text(&a["operationId"]),
            destination: target.address,
            amount_sats: amount,
            fee_rate: &a["feeRate"],
            max_fee_sats: cap,
            change_ref,
            inputs,
            outputs,
            input_sats: sum,
            fee_sats: f,
            change_sats,
            vbytes: w.div_ceil(4),
            transfer: transfer.then(|| Transfer {
                protected_value_sats: protected_value,
                postage_sats: amount,
                topup_sats: amount - protected_value,
                inscriptions: &a["inscriptions"],
            }),
        });
    }
    Err(Failure::new(if exceeded {
        "bitcoin payment exceeds approved fee cap"
    } else {
        "insufficient bitcoin for payment and fee"
    }))
}
pub(crate) async fn authenticate<'a>(
    h: &Host,
    owner: &'a Value,
    p: &'a Value,
    signed: Option<&Value>,
) -> Result<(PaymentPlan<'a>, SignedTx)> {
    require(p["inputs"].is_array(), "bitcoin payment review required")?;
    let plan = prepare(h, owner, p, p["kind"] == "inscription-transfer", true).await?;
    require(&json!(plan) == p, "bitcoin payment review changed")?;
    let tx = Template::new(
        plan.inputs
            .iter()
            .map(|i| (&i.point, i.script.as_str(), i.value_sats)),
        plan.outputs
            .iter()
            .map(|o| (o.amount_sats, o.script.as_str())),
        None,
    )?;
    let wire = match signed {
        Some(hex) => bytes(hex, MAX_WEIGHT, "invalid signed bitcoin payment")?,
        None => tx.sign(h, plan.inputs.iter().map(|i| i.key_ref)).await?,
    };
    let txid = tx.verify(&wire, plan.vbytes, plan.fee_sats)?;
    Ok((
        plan,
        SignedTx {
            txid,
            hex: hex(&wire),
        },
    ))
}
pub async fn run(h: &Host, cmd: Command, a: &Value) -> Result<Value> {
    let p = &a["plan"];
    match cmd {
        Command::PaymentCandidates => {
            let rows = a["utxos"]
                .as_array()
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            let mut admitted = candidates(h, &rows, false).await?;
            let mut inputs = std::mem::take(&mut admitted.inputs);
            admitted.attach_sources(&mut inputs)?;
            Ok(json!(inputs))
        }
        Command::PaymentPrepare | Command::TransferPrepare => Ok(json!(
            prepare(h, a, &a["input"], cmd == Command::TransferPrepare, false).await?
        )),
        Command::PaymentSign | Command::PaymentVerify => {
            let signed = (cmd == Command::PaymentVerify).then_some(&a["hex"]);
            let (plan, tx) = authenticate(h, a, p, signed).await?;
            Ok(
                json!({"hex":tx.hex,"txid":tx.txid,"network":a["network"],"walletPK":a["walletPK"],"operationId":plan.operation_id,"feeSats":plan.fee_sats,"vbytes":plan.vbytes,"inputSats":plan.input_sats,"changeSats":plan.change_sats}),
            )
        }

        _ => Err(Failure::new("unknown bitcoin payment command")),
    }
}

pub fn spends(a: &Value) -> Result<Value> {
    let s = &a["source"];
    let source =
        Outpoint::parse(s).ok_or_else(|| Failure::new("invalid bitcoin spending transaction"))?;
    let wire = bytes(&a["hex"], 4_000_000, "invalid bitcoin spending transaction")?;
    let tx = bitcoin_wire::spending_transaction(&wire).map_err(Failure::new)?;
    let matched = tx.inputs.iter().any(|i| {
        bitcoin_wire::displayed_hash(&i.prevout[..32]) == source.txid
            && i.prevout[32..] == source.output_index.to_le_bytes()
    });
    Ok(json!({"txid":tx.txid(),"spends":matched}))
}
