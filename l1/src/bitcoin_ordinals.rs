//! Authenticate recursive ord membership against transaction bytes and two canonical tips.
//! An uncovered row has unknown membership. Losing a cohort fence invalidates every row.
use crate::bitcoin_data::decode_hex;
use crate::bitcoin_discovery::checkpoint;
use crate::bitcoin_inventory::{hash, number, text};
use crate::bitcoin_machine::Host;
use crate::bitcoin_read::{inscription, Failure, Result};
use crate::bitcoin_types::{object, Classification, Inscription};
use crate::bitcoin_wire::transaction;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
fn hex(s: &str) -> bool {
    !s.is_empty()
        && s.len().is_multiple_of(2)
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Output<'a> {
    txid: &'a str,
    output_index: u32,
    value_sats: u64,
    confirmed: bool,
    script: &'a str,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Classified<'a> {
    txid: &'a str,
    output_index: u32,
    asset_classification: Classification,
    inscriptions: Vec<Inscription>,
    ordinal_index: Option<Tip>,
}
impl<'a> Output<'a> {
    fn unknown(&self) -> Classified<'a> {
        Classified {
            txid: self.txid,
            output_index: self.output_index,
            asset_classification: Classification::Unknown,
            inscriptions: Vec::new(),
            ordinal_index: None,
        }
    }
}
#[derive(Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
struct Tip {
    height: u64,
    block_hash: String,
}
async fn index(h: &Host) -> Option<Tip> {
    let height = h.call("json", json!(["/r/blockheight", 128])).await;
    let height = number(&height).filter(|n| (1..=0x7fff_ffff).contains(n))?;
    let block = h
        .call("json", json!([format!("/r/blockhash/{height}"), 128]))
        .await;
    if !hash(&block) || block != h.call("blockHash", json!([height])).await {
        return None;
    }
    Some(Tip {
        height,
        block_hash: text(&block).into(),
    })
}
async fn membership(
    h: &Host,
    o: &Output<'_>,
    count: &mut usize,
    cache: &mut HashMap<String, Value>,
) -> Option<Vec<Inscription>> {
    let point = format!("{}:{}", o.txid, o.output_index);
    let row = h
        .call("json", json!([format!("/r/utxo/{point}"), 1_000_000]))
        .await;
    if row["value"] != o.value_sats {
        return None;
    }
    let ids = row["inscriptions"].as_array()?;
    let mut seen = HashSet::new();
    if !ids
        .iter()
        .all(|v| inscription(text(v)).is_some() && seen.insert(text(v)))
    {
        return None;
    }
    *count += ids.len();
    if *count > 10_000 {
        return None;
    }
    let mut entries = Vec::new();
    for v in ids {
        let id = text(v);
        if !cache.contains_key(id) {
            let entry = h
                .call("json", json!([format!("/r/inscription/{id}"), 1_000_000]))
                .await;
            if entry.is_null() {
                return None;
            }
            cache.insert(id.to_owned(), entry);
        }
        let entry = &cache[id];
        let mime = entry.get("content_type")?;
        if entry["id"] != id
            || entry["output"] != point
            || entry["value"] != o.value_sats
            || !(mime.is_null()
                || mime
                    .as_str()
                    .is_some_and(|s| crate::bitcoin_inventory::text_length(s) <= 1024))
        {
            return None;
        }
        let (location, offset) = text(&entry["satpoint"]).rsplit_once(':')?;
        let n = offset.parse::<u64>().ok()?;
        if location != point || offset != n.to_string() || n >= o.value_sats {
            return None;
        }
        entries.push(Inscription {
            inscription_id: id.into(),
            offset: n,
            content_type: mime.as_str().map(str::to_owned),
        });
    }
    Some(entries)
}
async fn classify<'a>(h: &Host, outputs: &[Output<'a>]) -> Option<Vec<Classified<'a>>> {
    let opening = checkpoint(&h.call("checkpoint", json!([])).await).ok()?;
    let tip = index(h).await?;
    let mut classified: Vec<_> = outputs.iter().map(Output::unknown).collect();
    let mut transactions = HashMap::new();
    let mut bytes = 0;
    let mut covered = Vec::new();
    for (i, o) in outputs.iter().enumerate().filter(|(_, o)| o.confirmed) {
        let txid = o.txid;
        if !transactions.contains_key(txid) {
            let status = h.call("transactionStatus", json!([txid])).await;
            // A failed status request invalidates the cohort, whereas a successful
            // null status is an ordinary uncovered source.
            let status = status.get("value")?.clone();
            let raw = h.call("rawTransaction", json!([txid])).await;
            if !hex(text(&raw)) {
                return None;
            }
            bytes += text(&raw).len() / 2;
            if bytes > 16_000_000 {
                return None;
            }
            let wire = decode_hex(text(&raw).as_bytes()).ok()?;
            let tx = transaction(&wire, false).ok()?;
            if tx.txid() != txid {
                return None;
            }
            let sources: Vec<_> = tx
                .outputs
                .into_iter()
                .map(|(n, script)| (n, script.to_vec()))
                .collect();
            transactions.insert(txid, (status, sources));
        }
        let (status, sources) = &transactions[txid];
        if status["confirmed"] != true
            || !number(&status["height"]).is_some_and(|n| n <= tip.height)
            || !hash(&status["blockHash"])
        {
            continue;
        }
        let block = h.call("blockHash", json!([status["height"]])).await;
        if block.is_null() {
            return None;
        }
        if block != status["blockHash"] {
            continue;
        }
        if let Some((n, script)) = sources.get(o.output_index as usize) {
            if *n == o.value_sats
                && script.as_slice() == decode_hex(o.script.as_bytes()).ok()?.as_slice()
            {
                covered.push(i);
            }
        }
    }
    let mut count = 0;
    let mut cache = HashMap::new();
    for i in covered {
        if let Some(items) = membership(h, &outputs[i], &mut count, &mut cache).await {
            classified[i].asset_classification = if items.is_empty() {
                Classification::InscriptionFree
            } else {
                Classification::Inscribed
            };
            classified[i].inscriptions = items;
            classified[i].ordinal_index = Some(tip.clone());
        }
        if count > 10_000 {
            return None;
        }
    }
    if index(h).await? != tip || checkpoint(&h.call("checkpoint", json!([])).await).ok()? != opening
    {
        return None;
    }
    Some(classified)
}
pub(crate) async fn coverage(h: &Host, a: &Value) -> Result<Value> {
    let rows = a["outputs"]
        .as_array()
        .filter(|rows| rows.len() <= 10_000)
        .ok_or_else(|| Failure::new("invalid bitcoin ordinal outputs"))?;
    let mut outputs = Vec::with_capacity(rows.len());
    let mut seen = HashSet::new();
    for row in rows {
        let o = object::<Output>(row)
            .filter(|o| {
                crate::bitcoin_read::valid_hash(o.txid)
                    && (1..=crate::bitcoin_transaction::MAX_SATS).contains(&o.value_sats)
                    && o.script.len() <= 20_000
                    && hex(o.script)
            })
            .ok_or_else(|| Failure::new("invalid bitcoin ordinal output"))?;
        if !seen.insert((o.txid, o.output_index)) {
            return Err(Failure::new("duplicate bitcoin ordinal output"));
        }
        outputs.push(o);
    }
    if a["configured"] == true && outputs.iter().any(|o| o.confirmed) {
        if let Some(result) = classify(h, &outputs).await {
            return Ok(json!(result));
        }
    }
    Ok(json!(outputs
        .iter()
        .map(Output::unknown)
        .collect::<Vec<_>>()))
}
