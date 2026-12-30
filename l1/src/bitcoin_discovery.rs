//! Both BIP86 branches, full-checkpoint fencing, ownership and public inventory views.
use crate::bitcoin_inventory::{check, number, text, Wallet};
use crate::bitcoin_machine::{Host, Step};
use crate::bitcoin_read::{valid_hash, Failure, Result};
use crate::bitcoin_types::Command;
use crate::bitcoin_types::{
    object, BlockRef, Classification, Inscription, KeyRef, Outpoint, MAX_SAFE,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashSet};
pub(crate) const GAP: u64 = 20;
pub(crate) const SCAN_LIMIT: u64 = 10_000;
pub(crate) fn point(output: &Value) -> String {
    format!(
        "{}:{}",
        text(&output["txid"]),
        output.get("outputIndex").unwrap_or(&output["vout"])
    )
}
pub(crate) fn checkpoint(v: &Value) -> Result<Value> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Tip<'a> {
        height: u32,
        block_hash: &'a str,
    }
    let tip = object::<Tip>(v)
        .filter(|t| (1..=0x7fff_ffff).contains(&t.height) && valid_hash(t.block_hash))
        .ok_or_else(|| Failure::new("invalid confirmed bitcoin chain checkpoint"))?;
    Ok(json!(BlockRef {
        height: u64::from(tip.height),
        block_hash: tip.block_hash
    }))
}
// The tip is read only for a confirmed coinbase. Both calls use this same decision.
pub(crate) fn maturity(a: &Value) -> Result<Value> {
    if a["coinbase"] != true {
        return Ok(true.into());
    }
    const MATURITY: u64 = 100;
    if let Some(depth) = a.get("confirmations") {
        return Ok(number(depth).is_some_and(|n| n >= MATURITY).into());
    }
    if a["status"]["confirmed"] != true {
        return Ok(false.into());
    }
    let height = number(&a["status"]["block_height"])
        .ok_or_else(|| Failure::new("invalid bitcoin coinbase height"))?;
    let Some(tip) = a.get("tip") else {
        return Ok(json!("checkpoint"));
    };
    let depth = number(&tip["height"])
        .and_then(|t| t.checked_sub(height))
        .ok_or_else(|| Failure::new("bitcoin coinbase is beyond the current tip"))?;
    Ok((depth >= MATURITY - 1).into())
}
/// Provider fields remain opaque until the specific observation is admitted.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Coin {
    pub txid: Value,
    pub output_index: Value,
    pub value_sats: Value,
    confirmed: Value,
    pub script: Value,
}
impl Coin {
    pub fn reviewed(input: &Value) -> Self {
        Self {
            txid: input["txid"].clone(),
            output_index: input["outputIndex"].clone(),
            value_sats: input["valueSats"].clone(),
            confirmed: true.into(),
            script: input["script"].clone(),
        }
    }
    pub fn payment(input: &crate::bitcoin_types::PaymentInput) -> Self {
        Self {
            txid: json!(input.point.txid),
            output_index: input.point.output_index.into(),
            value_sats: input.value_sats.into(),
            confirmed: true.into(),
            script: json!(input.script),
        }
    }
    fn point(&self) -> String {
        format!("{}:{}", text(&self.txid), self.output_index)
    }
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OwnedOutput {
    #[serde(flatten)]
    coin: Coin,
    mature: bool,
    address: Value,
    key_ref: KeyRef,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Membership {
    asset_classification: Classification,
    ordinal_index: Value,
    inscriptions: Vec<Inscription>,
}
#[derive(Serialize)]
pub(crate) struct Classified {
    #[serde(flatten)]
    owned: OwnedOutput,
    #[serde(flatten)]
    membership: Membership,
}
impl Classified {
    fn eligible(&self, reserved: bool) -> bool {
        self.owned.coin.confirmed == true && self.owned.mature && !reserved
    }
    pub fn sats(&self) -> Result<u64> {
        number(&self.owned.coin.value_sats)
            .ok_or_else(|| Failure::new("invalid bitcoin output value"))
    }
}
pub(crate) struct Scan {
    pub outputs: Vec<Classified>,
    pub settled: bool,
}
pub(crate) async fn scan(h: &Host, w: &Wallet<'_>, net: &str) -> Result<Scan> {
    let initial = h.call("checkpoint", json!([])).await;
    let mut outputs = Vec::new();
    let mut seen = HashSet::new();
    let mut settled = true;
    let issued = w.issued[net];
    for (change, mut horizon) in [issued.receive, issued.change].into_iter().enumerate() {
        let mut index = 0;
        while index < horizon + GAP {
            check(
                index < SCAN_LIMIT,
                "bitcoin/discovery",
                "bitcoin address discovery limit reached",
            )?;
            let end = (index + 4).min(horizon + GAP).min(SCAN_LIMIT);
            let refs: Vec<_> = (index..end)
                .map(|i| KeyRef {
                    change: change as u32,
                    index: i as u32,
                })
                .collect();
            let rows = h.call("addressSummaries", json!([refs])).await;
            let rows = rows
                .as_array()
                .filter(|rows| rows.len() == refs.len())
                .ok_or_else(|| Failure::new("invalid bitcoin address summaries"))?;
            let mut used = Vec::new();
            for (offset, row) in rows.iter().enumerate() {
                settled &= row["usage"]["mempoolTxCount"] == 0;
                if row["usage"]["used"] == true {
                    horizon = horizon.max(index + offset as u64 + 1);
                    used.push((&refs[offset], &row["derived"]));
                }
            }
            if !used.is_empty() {
                let addresses: Vec<_> = used.iter().map(|(_, d)| &d["address"]).collect();
                let groups = h.call("unspentBatch", json!([addresses])).await;
                for (i, (key_ref, derived)) in used.iter().enumerate() {
                    for output in groups[i]
                        .as_array()
                        .ok_or_else(|| Failure::new("invalid bitcoin unspent observations"))?
                    {
                        check(
                            output["mature"].is_boolean(),
                            "bitcoin/discovery",
                            "bitcoin output maturity is unavailable",
                        )?;
                        check(
                            seen.insert(point(output)),
                            "bitcoin/discovery",
                            "duplicate bitcoin output",
                        )?;
                        outputs.push(OwnedOutput {
                            coin: Coin {
                                txid: output["txid"].clone(),
                                output_index: output["vout"].clone(),
                                value_sats: output["valueSats"].clone(),
                                confirmed: output["confirmed"].clone(),
                                script: derived["script"].clone(),
                            },
                            mature: output["mature"] == true,
                            address: derived["address"].clone(),
                            key_ref: **key_ref,
                        });
                    }
                }
            }
            index = end;
        }
    }
    let membership = classify(h, &outputs.iter().map(|o| &o.coin).collect::<Vec<_>>()).await?;
    let outputs = outputs
        .into_iter()
        .zip(membership)
        .map(|(owned, membership)| Classified { owned, membership })
        .collect();
    check(
        initial == h.call("checkpoint", json!([])).await,
        "bitcoin/changed",
        "bitcoin chain changed during inventory",
    )?;
    Ok(Scan { outputs, settled })
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Observation {
    txid: Value,
    output_index: Value,
    #[serde(deserialize_with = "crate::bitcoin_types::word")]
    asset_classification: Classification,
    ordinal_index: Value,
    inscriptions: Vec<Value>,
}
pub(crate) async fn classify(h: &Host, outputs: &[&Coin]) -> Result<Vec<Membership>> {
    if outputs.is_empty() {
        return Ok(Vec::new());
    }
    let response = h.call("classifyOutputs", json!([outputs])).await;
    check(
        response != "unavailable",
        "bitcoin/classification",
        "bitcoin inscription classification unavailable",
    )?;
    let observations = response
        .as_array()
        .filter(|rows| rows.len() == outputs.len())
        .ok_or_else(|| {
            Failure::coded(
                "bitcoin/classification",
                "incomplete bitcoin inscription classification",
            )
        })?;
    let mut ids = HashSet::new();
    let mut classified = Vec::with_capacity(outputs.len());
    for (output, obs) in outputs.iter().zip(observations) {
        const CODE: &str = "bitcoin/classification";
        let observation = object::<Observation>(obs)
            .filter(|r| r.txid == output.txid && r.output_index == output.output_index)
            .ok_or_else(|| Failure::coded(CODE, "invalid bitcoin inscription classification"))?;
        let class = observation.asset_classification;
        let index = observation.ordinal_index;
        let entries = observation.inscriptions;
        if class == Classification::Unknown {
            check(
                index.is_null() && entries.is_empty(),
                CODE,
                "invalid unknown bitcoin inscription classification",
            )?;
        } else {
            check(
                object::<BlockRef>(&index)
                    .is_some_and(|r| r.height <= MAX_SAFE && valid_hash(r.block_hash))
                    && (class == Classification::Inscribed) != entries.is_empty(),
                CODE,
                "invalid bitcoin inscription index observation",
            )?;
        }
        let amount = number(&output.value_sats);
        let mut items = Vec::with_capacity(entries.len());
        for entry in &entries {
            let item = Inscription::location(entry, amount)
                .filter(|i| ids.insert(i.inscription_id.clone()))
                .ok_or_else(|| Failure::coded(CODE, "invalid bitcoin inscription location"))?;
            items.push(item);
        }
        items.sort_by(|a, b| (a.offset, &a.inscription_id).cmp(&(b.offset, &b.inscription_id)));
        classified.push(Membership {
            asset_classification: class,
            inscriptions: items,
            ordinal_index: index,
        });
    }
    Ok(classified)
}
pub(crate) struct InscriptionList {
    pub groups: Vec<Located>,
    pub unknown_outpoints: Vec<String>,
}
impl InscriptionList {
    pub(crate) fn into_value(self) -> Value {
        let mut items = Vec::new();
        for group in self.groups {
            let ids = json!(group.ids());
            items.extend(group.items().map(|mut item| {
                item["coLocatedInscriptionIds"] = ids.clone();
                item
            }));
        }
        json!({"items":items,"complete":self.unknown_outpoints.is_empty(),"unknownOutpoints":self.unknown_outpoints})
    }
}

pub(crate) struct Located {
    output: Classified,
    point: String,
    reserved: bool,
}
impl Located {
    pub fn ids(&self) -> Vec<&str> {
        self.output
            .membership
            .inscriptions
            .iter()
            .map(|i| i.inscription_id.as_str())
            .collect()
    }
    pub fn items(&self) -> impl Iterator<Item = Value> + '_ {
        let owned = &self.output.owned;
        let coin = &owned.coin;
        self.output
            .membership
            .inscriptions
            .iter()
            .map(move |inscription| {
                #[derive(Serialize)]
                #[serde(rename_all = "camelCase")]
                struct Item<'a> {
                    #[serde(flatten)]
                    inscription: &'a Inscription,
                    txid: &'a Value,
                    output_index: &'a Value,
                    address: &'a Value,
                    value_sats: &'a Value,
                    confirmed: &'a Value,
                    mature: bool,
                    reserved: bool,
                    outpoint: &'a str,
                    transferable: bool,
                }
                json!(Item {
                    inscription,
                    txid: &coin.txid,
                    output_index: &coin.output_index,
                    address: &owned.address,
                    value_sats: &coin.value_sats,
                    confirmed: &coin.confirmed,
                    mature: owned.mature,
                    reserved: self.reserved,
                    outpoint: &self.point,
                    transferable: self.output.eligible(self.reserved)
                })
            })
    }
}
pub(crate) fn project(
    cmd: Command,
    key: &str,
    net: &str,
    pk: Value,
    outputs: Vec<Classified>,
    reserved: &BTreeSet<String>,
) -> Result<Step> {
    let mut owned = 0u128;
    let mut confirmed = 0;
    let mut available = 0;
    let mut protected = 0;
    let mut unknown = 0;
    let mut pending = 0;
    let mut groups = Vec::new();
    let mut missing = Vec::new();
    let mut utxos = Vec::new();
    for o in outputs {
        let sats = u128::from(o.sats()?);
        let coin = &o.owned.coin;
        let point = coin.point();
        let held = reserved.contains(&point);
        let eligible = o.eligible(held);
        let class = o.membership.asset_classification;
        let ordinary = eligible && class == Classification::InscriptionFree;
        if matches!(cmd, Command::Balance | Command::Inventory) {
            owned += sats;
            if coin.confirmed == true {
                confirmed += sats;
            } else {
                pending += sats;
            }
            if ordinary {
                available += sats;
            }
            match class {
                Classification::Inscribed => protected += sats,
                Classification::Unknown => unknown += sats,
                _ => {}
            }
        }
        if cmd == Command::Inscriptions {
            if class == Classification::Unknown {
                missing.push(point.clone());
            }
            if !o.membership.inscriptions.is_empty() {
                groups.push(Located {
                    output: o,
                    point,
                    reserved: held,
                });
            }
        } else if matches!(cmd, Command::Utxos | Command::Inventory) {
            #[derive(Serialize)]
            #[serde(rename_all = "camelCase")]
            struct Utxo {
                #[serde(flatten)]
                output: Classified,
                reserved: bool,
                spendable_as_bitcoin: bool,
            }
            utxos.push(json!(Utxo {
                output: o,
                reserved: held,
                spendable_as_bitcoin: ordinary
            }));
        }
    }
    Ok(Step::Done(match cmd {
        Command::Utxos => Value::Array(utxos),
        Command::Inscriptions => {
            missing.sort();
            return Ok(Step::Inscriptions(InscriptionList {
                groups,
                unknown_outpoints: missing,
            }));
        }
        Command::Balance | Command::Inventory => {
            let balance = json!({"walletId":key,"network":net,"walletPK":pk,"ownedSats":owned.to_string(),"confirmedSats":confirmed.to_string(),
            "availableSats":available.to_string(),"protectedSats":protected.to_string(),"unknownSats":unknown.to_string(),"pendingSats":pending.to_string()});
            if cmd == Command::Inventory {
                json!({"balance":balance,"utxos":utxos})
            } else {
                balance
            }
        }
        _ => return Err(Failure::new("unknown bitcoin inventory projection")),
    }))
}

fn require_free(class: Classification) -> Result<()> {
    check(
        class != Classification::Inscribed,
        "bitcoin/protected-input",
        "bitcoin input contains an inscription",
    )?;
    check(
        class == Classification::InscriptionFree,
        "bitcoin/unknown-input",
        "bitcoin input inscription status is unknown",
    )
}
pub(crate) fn funding_membership(
    coins: &[Coin],
    classified: &[Membership],
    kind: crate::bitcoin_inventory::Kind,
    plan: &Value,
) -> Result<()> {
    for (coin, membership) in coins.iter().zip(classified) {
        let class = membership.asset_classification;
        if kind == crate::bitcoin_inventory::Kind::InscriptionTransfer
            && coin.point() == point(&plan["inputs"][0])
        {
            check(
                class != Classification::Unknown,
                "bitcoin/unknown-input",
                "bitcoin input inscription status is unknown",
            )?;
            check(
                class == Classification::Inscribed
                    && json!(membership.inscriptions) == plan["inscriptions"],
                "bitcoin/inscription-changed",
                "bitcoin input inscriptions changed",
            )?;
        } else {
            require_free(class)?;
        }
    }
    Ok(())
}
pub(crate) fn outpoints(request: &Value) -> Result<Vec<Outpoint>> {
    let error = || Failure::coded("bitcoin/inputs", "explicit bitcoin outpoints required");
    let rows = request
        .as_array()
        .filter(|v| (1..=1000).contains(&v.len()))
        .ok_or_else(error)?;
    let mut seen = HashSet::new();
    rows.iter()
        .map(|v| {
            let (id, index) = text(v).split_once(':').ok_or_else(error)?;
            let n = index.parse::<u32>().map_err(|_| error())?;
            if !crate::bitcoin_read::valid_hash(id)
                || n.to_string() != index
                || !seen.insert(text(v))
            {
                return Err(error());
            }
            Ok(Outpoint {
                txid: id.into(),
                output_index: n,
            })
        })
        .collect()
}
pub(crate) async fn transfer_sources(
    h: &Host,
    state: &Value,
    w: &Wallet<'_>,
    net: &str,
    a: &Value,
) -> Result<(Value, Vec<Value>)> {
    let scan = scan(h, w, net).await?;
    let mut sources = scan.outputs.iter().filter(|o| {
        o.membership
            .inscriptions
            .iter()
            .any(|i| a["inscriptionId"] == i.inscription_id)
    });
    let source = sources.next();
    if source.is_none() || sources.next().is_some() {
        check(
            !scan
                .outputs
                .iter()
                .any(|o| o.membership.asset_classification == Classification::Unknown),
            "bitcoin/unknown-input",
            "bitcoin input inscription status is unknown",
        )?;
        return Err(Failure::coded(
            "bitcoin/inscription",
            "owned bitcoin inscription unavailable",
        ));
    }
    let source = source.unwrap();
    let reserved =
        crate::bitcoin_inventory::reservations(state, w.id, net, &a["uid"], &Value::Null)?;
    check(
        source.eligible(reserved.contains(&source.owned.coin.point())),
        "bitcoin/inputs",
        "bitcoin inscription output unavailable",
    )?;
    check(
        !a["feeOutpoints"]
            .as_array()
            .is_some_and(|v| v.contains(&Value::String(source.owned.coin.point()))),
        "bitcoin/inputs",
        "bitcoin inscription output cannot fund its own fees",
    )?;
    let selected: BTreeSet<_> = outpoints(&a["feeOutpoints"])?
        .iter()
        .map(ToString::to_string)
        .collect();
    let fees: Vec<_> = scan
        .outputs
        .iter()
        .filter(|o| selected.contains(&o.owned.coin.point()))
        .collect();
    check(
        fees.len() == selected.len(),
        "bitcoin/inputs",
        "bitcoin output unavailable",
    )?;
    for o in &fees {
        require_free(o.membership.asset_classification)?;
    }
    check(
        fees.iter()
            .all(|o| o.eligible(reserved.contains(&o.owned.coin.point()))),
        "bitcoin/inputs",
        "bitcoin output unavailable",
    )?;
    Ok((json!(source), fees.into_iter().map(|o| json!(o)).collect()))
}
pub(crate) async fn observed_sources(
    h: &Host,
    mut state: Value,
    uid: &Value,
    net: &str,
    key: &str,
    outputs: &[crate::bitcoin_funding::Selected],
    refs: impl Iterator<Item = KeyRef>,
) -> Result<Value> {
    let w = crate::bitcoin_inventory::wallet(&state, key)?;
    let mut floors = w.issued[net];
    for r in refs {
        let floor = if r.change == 0 {
            &mut floors.receive
        } else {
            &mut floors.change
        };
        let index = u64::from(r.index);
        if index >= SCAN_LIMIT - GAP {
            return Err(Failure::new("invalid bitcoin address key reference"));
        }
        *floor = (*floor).max(index + 1);
    }
    if floors != w.issued[net] {
        let key = key.to_owned();
        let net = net.to_owned();
        let entropy = w.entropy.to_owned();
        let identity = w.chain(&net).clone();
        state = h
            .update(None, move |mut next| {
                crate::bitcoin_inventory::active(&next)?;
                let current = crate::bitcoin_inventory::wallet(&next, &key)?;
                check(
                    current.entropy == entropy,
                    "bitcoin/changed",
                    "bitcoin wallet key owner changed",
                )?;
                crate::bitcoin_inventory::chain(&identity, &net, current.chains.get(&net))?;
                for (branch, floor) in [("receive", floors.receive), ("change", floors.change)] {
                    let issued = &mut next["wallets"][&key]["issued"][&net][branch];
                    *issued = number(issued).unwrap().max(floor).into();
                }
                Ok(next)
            })
            .await;
    }
    let reserved = crate::bitcoin_inventory::reservations(&state, key, net, uid, &Value::Null)?;
    check(
        outputs
            .iter()
            .all(|o| o.available && !reserved.contains(&o.point.to_string())),
        "bitcoin/inputs",
        "bitcoin output unavailable",
    )?;
    Ok(state)
}

pub fn dust_minimum(script_type: &str) -> Result<u64> {
    match script_type {
        "pkh" => Ok(546),
        "sh" => Ok(540),
        "wpkh" => Ok(294),
        "wsh" | "tr" => Ok(330),
        _ => Err(Failure::new("unsupported bitcoin payment destination")),
    }
}
pub(crate) fn destination_amount(input: &Value) -> Result<Value> {
    let floor = dust_minimum(text(&input["scriptType"]))?;
    let amount = number(&input["amountSats"])
        .ok_or_else(|| Failure::new("invalid bitcoin payment amount"))?;
    if input["inscribed"] == true {
        return Ok(amount.max(floor).into());
    }
    if amount < floor {
        return Err(Failure::new("bitcoin payment destination amount is dust"));
    }
    Ok(amount.into())
}
