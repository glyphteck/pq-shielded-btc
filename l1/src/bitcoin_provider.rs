//! Translate chain-provider observations into wallet facts.
use crate::bitcoin_types::Rule;
use crate::bitcoin_types::{object, BlockRef, ChainIdentity, MAX_SAFE};
use crate::{
    bitcoin_inventory::{hash, number, text},
    bitcoin_read::{Failure, Result},
    bitcoin_transaction::{bytes, require},
    bitcoin_wire,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(crate) fn genesis() -> &'static BTreeMap<String, String> {
    static GENESIS: std::sync::OnceLock<BTreeMap<String, String>> = std::sync::OnceLock::new();
    GENESIS.get_or_init(|| {
        serde_json::from_str(include_str!("../bitcoingenesis.json"))
            .expect("bitcoin genesis configuration")
    })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoreAmount {
    value: f64,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Counts {
    chain_tx_count: u64,
    mempool_tx_count: u64,
}
impl Counts {
    fn summary(&self) -> Value {
        #[derive(Serialize)]
        struct Summary<'a> {
            used: bool,
            #[serde(flatten)]
            counts: &'a Counts,
        }
        json!(Summary {
            used: self.chain_tx_count > 0 || self.mempool_tx_count > 0,
            counts: self
        })
    }
}
#[derive(Deserialize)]
#[serde(
    tag = "type",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
enum Activity {
    Receive {
        #[serde(default)]
        txid: Value,
        #[serde(default)]
        vout: Value,
    },
    Spend {
        #[serde(default)]
        prevout_txid: Value,
        #[serde(default)]
        prevout_vout: Value,
    },
}
struct Event<'a> {
    activity: Activity,
    raw: &'a Value,
}
impl Event<'_> {
    fn point(&self) -> (&Value, &Value) {
        match &self.activity {
            Activity::Receive { txid, vout } => (txid, vout),
            Activity::Spend {
                prevout_txid,
                prevout_vout,
            } => (prevout_txid, prevout_vout),
        }
    }
    fn key(&self) -> (&str, Option<u64>) {
        let (hash, index) = self.point();
        (text(hash), number(index))
    }
    fn received(&self) -> bool {
        matches!(self.activity, Activity::Receive { .. })
    }
}
fn activity(value: &Value) -> Result<Vec<Event<'_>>> {
    let rows = value
        .as_array()
        .ok_or_else(|| Failure::new("invalid bitcoin core descriptor activity"))?;
    Ok(rows
        .iter()
        .filter(|raw| raw["type"].is_string())
        .filter_map(|raw| object(raw).map(|activity| Event { activity, raw }))
        .collect())
}
pub async fn core_broadcast(host: &crate::bitcoin_machine::Host, request: &Value) -> Result<Value> {
    let txid = &request["txid"];
    let reply = host.call("send", json!([])).await;
    if let Some(returned) = reply.get("returned") {
        require(hash(returned), "invalid bitcoin core hash")?;
        require(
            returned == txid,
            "bitcoin core broadcast returned another transaction id",
        )?;
    } else if reply["code"] != -27 || host.call("status", json!([])).await["confirmed"] != true {
        host.call("throw", json!([])).await;
        return Err(Failure::new("missing bitcoin core broadcast error"));
    }
    Ok(txid.clone())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ObservedOutput {
    value_sats: u64,
    script: String,
}
#[derive(Serialize)]
struct ObservedTransaction {
    id: String,
    coinbase: bool,
    output: Option<ObservedOutput>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FundingOutput {
    pub vout: u32,
    pub value: u64,
}

// One parse per source transaction, including when an address appears more
// than once. The provider's unspent rows alone never establish ownership.
pub(crate) fn funding_outputs(
    wire: &[u8],
    txid: &str,
    script: &[u8],
    outputs: &[FundingOutput],
) -> Result<bool> {
    require(
        !script.is_empty() && (1..=10_000).contains(&outputs.len()),
        "invalid bitcoin funding outputs",
    )?;
    let tx = bitcoin_wire::transaction(wire, false).map_err(Failure::new)?;
    require(tx.txid() == txid, "bitcoin funding transaction mismatch")?;
    let mut seen = std::collections::HashSet::with_capacity(outputs.len());
    for output in outputs {
        require(
            output.value > 0
                && seen.insert(output.vout)
                && tx.outputs.get(output.vout as usize) == Some(&(output.value, script)),
            "bitcoin funding output mismatch",
        )?;
    }
    Ok(tx.coinbase)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PackageEntry {
    id: String,
    witness_id: String,
    hex: String,
}
pub fn run(cmd: Rule, a: &Value) -> Result<Value> {
    match cmd {
        Rule::AddressSummary => object::<Counts>(a)
            .filter(|c| c.chain_tx_count <= MAX_SAFE && c.mempool_tx_count <= MAX_SAFE)
            .map(|c| c.summary())
            .ok_or_else(|| Failure::new("invalid bitcoin address summary")),
        Rule::CoreAmount => {
            let invalid = || Failure::new("invalid bitcoin core amount");
            let btc = object::<CoreAmount>(a).ok_or_else(invalid)?.value;
            let sats = (btc * 100_000_000.0).round() as u64;
            // Every valid satoshi total fits exactly in a JS number. Validate
            // the original BTC number by round-trip, without a float tolerance.
            if sats > crate::bitcoin_transaction::MAX_SATS || sats as f64 / 100_000_000.0 != btc {
                return Err(invalid());
            }
            Ok(sats.into())
        }
        Rule::CoreAddressSummary => {
            let events = a
                .as_array()
                .ok_or_else(|| Failure::new("invalid bitcoin core descriptor activity"))?;
            let mut chain = std::collections::HashSet::new();
            let mut pool = std::collections::HashSet::new();
            for event in events {
                let set = if event["confirmed"] == true {
                    &mut chain
                } else {
                    &mut pool
                };
                set.insert(text(&event["txid"]));
            }
            Ok(Counts {
                chain_tx_count: chain.len() as u64,
                mempool_tx_count: pool.len() as u64,
            }
            .summary())
        }
        Rule::CoreUnspentOutput => {
            let row = &a["entry"];
            if row["valueSats"] == 0 {
                return Ok(Value::Null);
            }
            let mature = crate::bitcoin_discovery::maturity(a)?;
            Ok(
                json!({"txid":row["txid"], "vout":row["vout"], "valueSats":row["valueSats"],
                "confirmed": number(&a["confirmations"]).is_some_and(|n| n > 0), "mature":mature}),
            )
        }
        Rule::CoreUnspent => {
            let events = activity(a)?;
            let mut positions = std::collections::HashMap::new();
            let mut rows = Vec::new();
            for event in events.iter().filter(|e| e.received()) {
                let i = *positions.entry(event.key()).or_insert_with(|| {
                    rows.push(None);
                    rows.len() - 1
                });
                rows[i] = Some(event.raw);
            }
            for event in events.iter().filter(|e| !e.received()) {
                if let Some(i) = positions.get(&event.key()) {
                    rows[*i] = None;
                }
            }
            let received: Vec<_> = rows.into_iter().flatten().collect();
            require(
                received.len() <= 10_000,
                "bitcoin core unspent output limit reached",
            )?;
            Ok(json!(received))
        }
        Rule::CoreOutput => {
            let events = activity(&a["events"])?;
            let point = (&a["txid"], &a["outputIndex"]);
            let receive = events
                .iter()
                .find(|e| e.received() && e.point() == point)
                .map(|e| e.raw)
                .filter(|e| e["valueSats"] == a["valueSats"])
                .ok_or_else(|| Failure::new("bitcoin core output activity unavailable"))?;
            let mut spends = events
                .iter()
                .filter(|e| !e.received() && e.point() == point);
            let spend = spends.next().map(|e| e.raw);
            require(
                spends.next().is_none(),
                "conflicting bitcoin core output activity",
            )?;
            let mature = crate::bitcoin_discovery::maturity(
                &json!({"coinbase":a["coinbase"],"status":{"confirmed":receive["confirmed"],"block_height":receive["height"]},"tip":a["tip"]}),
            )?;
            let mut output = json!({"confirmed":receive["confirmed"],"mature":mature,"spent":spend.is_some(),"valueSats":receive["valueSats"],"script":a["script"]});
            if let Some(spend) = spend {
                output["spendingTxid"] = spend["txid"].clone();
            }
            Ok(output)
        }
        Rule::ProviderIdentity => {
            require(
                genesis().get(text(&a["network"])).map(String::as_str) == a["genesisHash"].as_str()
                    && hash(&a["genesisHash"])
                    && hash(&a["anchorHash"]),
                "bitcoin provider chain identity mismatch",
            )?;
            Ok(json!(ChainIdentity {
                network: text(&a["network"]),
                genesis_hash: text(&a["genesisHash"]),
                anchor: BlockRef {
                    height: 1,
                    block_hash: text(&a["anchorHash"])
                }
            }))
        }
        Rule::WireHeader => {
            let wire = bytes(&a["hex"], 80, "invalid bitcoin block header")?;
            Ok(bitcoin_wire::header_hash(&wire)
                .map_err(Failure::new)?
                .into())
        }
        Rule::FundingOutputs => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Source<'a> {
                hex: &'a str,
                txid: &'a str,
                script: &'a str,
                outputs: Vec<FundingOutput>,
            }
            let source = object::<Source>(a)
                .filter(|s| {
                    s.script.len() <= 20_000 && !s.hex.bytes().any(|b| b.is_ascii_uppercase())
                })
                .ok_or_else(|| Failure::new("invalid bitcoin funding outputs"))?;
            let wire =
                crate::bitcoin_data::decode_hex(source.hex.as_bytes()).map_err(Failure::new)?;
            let script =
                crate::bitcoin_data::decode_hex(source.script.as_bytes()).map_err(Failure::new)?;
            Ok(funding_outputs(&wire, source.txid, &script, &source.outputs)?.into())
        }
        Rule::WireTransaction => {
            let wire = bytes(
                &a["hex"],
                bitcoin_wire::MAX_BYTES,
                "invalid bitcoin raw transaction",
            )?;
            let tx = bitcoin_wire::transaction(&wire, false).map_err(Failure::new)?;
            let output = a
                .get("outputIndex")
                .map(|index| {
                    let (value, script) = number(index)
                        .and_then(|n| usize::try_from(n).ok())
                        .and_then(|i| tx.outputs.get(i))
                        .ok_or_else(|| Failure::new("bitcoin core output does not exist"))?;
                    Ok::<_, Failure>(ObservedOutput {
                        value_sats: *value,
                        script: crate::bitcoin_transaction::hex(script),
                    })
                })
                .transpose()?;
            Ok(json!(ObservedTransaction {
                id: tx.txid(),
                coinbase: tx.coinbase,
                output
            }))
        }
        Rule::WirePackage => {
            let entries = a
                .as_array()
                .filter(|v| (1..=2).contains(&v.len()))
                .ok_or_else(|| Failure::new("invalid exit package"))?;
            let mut package: Vec<PackageEntry> = Vec::with_capacity(entries.len());
            for item in entries {
                let wire = bytes(
                    item,
                    bitcoin_wire::MAX_BYTES,
                    "invalid bitcoin raw transaction",
                )?;
                let tx = bitcoin_wire::spending_transaction(&wire).map_err(Failure::new)?;
                let id = tx.txid();
                if let Some(parent) = package.first() {
                    require(
                        parent.id != id
                            && tx.inputs.iter().any(|i| {
                                bitcoin_wire::displayed_hash(&i.prevout[..32]) == parent.id
                            }),
                        "invalid exit package topology",
                    )?;
                }
                package.push(PackageEntry {
                    id,
                    witness_id: tx.witness_id(),
                    hex: crate::bitcoin_transaction::hex(&wire),
                });
            }
            Ok(json!(package))
        }
        Rule::InputCoinbase => {
            #[derive(Deserialize)]
            struct Input {
                is_coinbase: bool,
            }
            let error = || Failure::new("invalid bitcoin transaction inputs");
            let inputs = a.as_array().filter(|r| !r.is_empty()).ok_or_else(error)?;
            let mut coin = false;
            for row in inputs {
                coin |= object::<Input>(row).ok_or_else(error)?.is_coinbase;
            }
            require(
                !coin || inputs.len() == 1,
                "invalid bitcoin transaction inputs",
            )?;
            Ok(coin.into())
        }
        Rule::FeeTarget => Ok(json!([6, "CONSERVATIVE"])),
        Rule::FeeQuote => {
            let rate = if a.get("recommended").is_some() {
                a["recommended"]["hourFee"].as_f64()
            } else {
                number(&a["satsPerKvB"]).map(|n| n as f64 / 1000.)
            };
            rate.filter(|n| *n > 0.).map(|n| json!(n)).ok_or_else(|| {
                Failure::new(if a.get("recommended").is_some() {
                    "bitcoin fee estimate unavailable"
                } else {
                    "bitcoin core fee estimate unavailable; supply an explicit fee rate"
                })
            })
        }
        Rule::CoreKnownBroadcast => Ok((a["code"] == -27).into()),
        Rule::CoreConfirmedBroadcast => Ok((a["confirmed"] == true).into()),
        Rule::PublicationLimit => Ok(crate::bitcoin_transaction::MAX_WEIGHT.into()),
        Rule::PublicationFile => {
            require(
                a["file"] == true
                    && number(&a["size"])
                        .is_some_and(|n| n <= crate::bitcoin_transaction::MAX_WEIGHT as u64),
                "bitcoin publication file exceeds the transaction size bound",
            )?;
            let extension = text(&a["extension"]).to_ascii_lowercase();
            let mime = [&a["contentType"], &a["mimeTypes"][extension]]
                .into_iter()
                .find(|v| v.as_str().is_some_and(|s| !s.is_empty()))
                .cloned()
                .unwrap_or(json!("application/octet-stream"));
            Ok(mime)
        }
        _ => Err(Failure::new("unknown bitcoin provider rule")),
    }
}
