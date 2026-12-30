//! Admission and transitions for the encrypted direct-wallet inventory.
use crate::bitcoin_types::Command;
use crate::bitcoin_types::Rule;
use crate::bitcoin_types::{object, MAX_SAFE};
use crate::{
    bitcoin_discovery::{self as discovery, GAP, SCAN_LIMIT},
    bitcoin_machine::{Host, Step},
    bitcoin_read::{valid_hash, Failure, Result},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
pub(crate) const NETWORKS: [&str; 2] = ["MAINNET", "REGTEST"];
pub(crate) fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
pub(crate) fn number(v: &Value) -> Option<u64> {
    v.as_u64().filter(|n| *n <= MAX_SAFE)
}
pub(crate) fn hash(v: &Value) -> bool {
    valid_hash(text(v))
}
pub(crate) fn check(ok: bool, code: &'static str, message: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Failure::coded(code, message))
    }
}
pub(crate) fn id(v: &Value) -> bool {
    valid_id(text(v))
}
pub(crate) fn valid_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn network(v: &Value) -> Result<&str> {
    check(
        NETWORKS.contains(&text(v)),
        "bitcoin/network",
        "unsupported bitcoin wallet network",
    )?;
    Ok(text(v))
}
pub(crate) fn active(state: &Value) -> Result<()> {
    check(
        state["status"] != "retiring",
        "bitcoin/retiring",
        "bitcoin wallets are retiring",
    )
}
pub(crate) fn chain(value: &Value, net: &str, expected: Option<&Value>) -> Result<()> {
    check(
        crate::bitcoin_types::object::<crate::bitcoin_types::ChainIdentity>(value).is_some_and(
            |c| {
                value["anchor"].is_object()
                    && c.network == net
                    && valid_hash(c.genesis_hash)
                    && c.anchor.height == 1
                    && valid_hash(c.anchor.block_hash)
            },
        ),
        "bitcoin/chain",
        "invalid bitcoin chain identity",
    )?;
    check(
        expected.is_none_or(|e| e == value),
        "bitcoin/chain",
        "bitcoin wallet belongs to a different chain",
    )
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WalletHeader<'a> {
    id: &'a str,
    kind: &'a str,
    entropy: &'a str,
    created_at: i64,
}
#[derive(Copy, Clone, Default, PartialEq, Serialize)]
pub(crate) struct Issued {
    pub receive: u64,
    pub change: u64,
}
pub(crate) struct Wallet<'a> {
    pub record: &'a Value,
    pub id: &'a str,
    pub entropy: &'a str,
    pub chains: &'a Map<String, Value>,
    pub issued: std::collections::BTreeMap<&'static str, Issued>,
    created_at: i64,
}
impl Wallet<'_> {
    pub fn chain(&self, net: &str) -> &Value {
        self.chains.get(net).unwrap_or(&Value::Null)
    }
    fn summary(&self) -> Value {
        let mut summary = json!({"id":self.id,"kind":"bip86","createdAt":self.created_at});
        if let Some(purpose) = self.record.get("purpose") {
            summary["purpose"] = purpose.clone();
        }
        if let Some(name) = self.record.get("name") {
            summary["name"] = name.clone();
        }
        summary
    }
}
// A label can change and the SDK can create unrelated wallets. Only the
// authenticated purpose on the wallet record identifies the savings wallet.
fn savings_wallet(state: &Value) -> Result<Option<Wallet<'_>>> {
    active(state)?;
    let mut found = None;
    for id in keys(state, "wallets")? {
        let row = wallet(state, id)?;
        if let Some(purpose) = row.record.get("purpose") {
            check(
                purpose == "savings" && found.is_none(),
                "bitcoin/wallet",
                "ambiguous bitcoin wallet purpose",
            )?;
            found = Some(row);
        }
    }
    Ok(found)
}

pub(crate) fn wallet<'a>(state: &'a Value, key: &str) -> Result<Wallet<'a>> {
    let record = &state["wallets"][key];
    let invalid = || Failure::coded("bitcoin/wallet", "bitcoin wallet unavailable");
    let header = object::<WalletHeader>(record)
        .filter(|w| {
            w.id == key
                && valid_id(w.entropy)
                && w.kind == "bip86"
                && w.created_at.unsigned_abs() <= MAX_SAFE
        })
        .ok_or_else(invalid)?;
    let chains = record["chains"]
        .as_object()
        .filter(|c| c.keys().all(|k| NETWORKS.contains(&k.as_str())))
        .ok_or_else(invalid)?;
    let mut issued = std::collections::BTreeMap::new();
    for net in NETWORKS {
        let count = |branch: &str| -> Result<u64> {
            let n = number(&record["issued"][net][branch])
                .filter(|n| *n <= SCAN_LIMIT - GAP)
                .ok_or_else(|| {
                    Failure::coded("bitcoin/wallet", "invalid bitcoin address inventory")
                })?;
            if let Some(identity) = chains.get(net) {
                chain(identity, net, None)?;
            } else {
                check(
                    n == 0,
                    "bitcoin/chain",
                    "issued bitcoin addresses require a bound chain",
                )?;
            }
            Ok(n)
        };
        issued.insert(
            net,
            Issued {
                receive: count("receive")?,
                change: count("change")?,
            },
        );
    }
    Ok(Wallet {
        record,
        id: header.id,
        entropy: header.entropy,
        created_at: header.created_at,
        chains,
        issued,
    })
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn name_whitespace(c: char) -> bool {
    c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}')
}
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn text_length(s: &str) -> usize {
    s.encode_utf16().count()
}
#[cfg(target_arch = "wasm32")]
pub(crate) use crate::bitcoin_inventory_port::text_length;

fn name(value: &Value) -> Result<String> {
    let error = || Failure::coded("bitcoin/name", "invalid bitcoin wallet name");
    let text = value.as_str().ok_or_else(error)?;
    #[cfg(target_arch = "wasm32")]
    {
        crate::bitcoin_inventory_port::trimmed_name(text).ok_or_else(error)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let trimmed = text.trim_matches(name_whitespace);
        (text_length(trimmed) <= 64)
            .then(|| trimmed.to_owned())
            .ok_or_else(error)
    }
}
pub(crate) fn conflict(v: &Value) -> Result<()> {
    check(
        hash(&v["sourceOutpoint"]["txid"])
            && number(&v["sourceOutpoint"]["outputIndex"]).is_some_and(|n| n <= u32::MAX as u64)
            && hash(&v["spendingTxid"])
            && number(&v["height"]).is_some()
            && hash(&v["blockHash"]),
        "bitcoin/conflict",
        "bitcoin conflict proof unavailable",
    )
}
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Kind {
    Payment,
    EscrowFunding,
    Publication,
    InscriptionTransfer,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Prepared,
    Signed,
    Pending,
    Confirmed,
    Conflicted,
    Cancelled,
}
impl State {
    pub fn pending(self) -> bool {
        matches!(self, Self::Signed | Self::Pending)
    }
    pub fn resumable(self) -> bool {
        self.pending() || matches!(self, Self::Confirmed | Self::Conflicted)
    }
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Operation {
    pub id: String,
    #[serde(deserialize_with = "crate::bitcoin_types::word")]
    pub kind: Kind,
    #[serde(deserialize_with = "crate::bitcoin_types::word")]
    pub state: State,
    pub network: String,
    pub review: Value,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub wallet_id: Option<Value>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub package: Option<Value>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub file: Option<Value>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub signed: Option<Value>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub receipt: Option<Value>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub conflict_proof: Option<Value>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}
// A persisted null and an absent field are distinct during compare-and-swap.
fn present<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> std::result::Result<Option<Value>, D::Error> {
    Value::deserialize(de).map(Some)
}
impl Operation {
    pub fn wallet_id(&self) -> &Value {
        self.wallet_id.as_ref().unwrap_or(&Value::Null)
    }
}
pub(crate) fn operation(s: &Value, key: &str, uid: &Value) -> Result<Operation> {
    let op = object::<Operation>(&s["operations"][key])
        .filter(|op| {
            valid_id(&op.id)
                && op.id == key
                && NETWORKS.contains(&op.network.as_str())
                && op.review["operationId"] == key
                && &op.review["uid"] == uid
                && &op.review["walletId"] == op.wallet_id()
                && op.review["network"] == op.network
                && op.review["inputs"].is_array()
        })
        .ok_or_else(|| Failure::coded("bitcoin/operation", "invalid bitcoin operation"))?;
    let w = wallet(s, text(op.wallet_id()))?;
    chain(&op.review["chain"], &op.network, None)?;
    check(
        Some(&op.review["chain"]) == w.chains.get(&op.network),
        "bitcoin/chain",
        "bitcoin operation chain changed",
    )?;
    if op.state == State::Conflicted {
        conflict(op.conflict_proof.as_ref().unwrap_or(&Value::Null))?;
    }
    Ok(op)
}
pub(crate) fn keys<'a>(state: &'a Value, field: &str) -> Result<impl Iterator<Item = &'a String>> {
    Ok(state[field]
        .as_object()
        .ok_or_else(|| Failure::coded("bitcoin/wallet", "bitcoin wallet unavailable"))?
        .keys())
}
pub(crate) fn reservations(
    s: &Value,
    key: &str,
    net: &str,
    uid: &Value,
    except: &Value,
) -> Result<BTreeSet<String>> {
    let mut reserved = BTreeSet::new();
    for k in keys(s, "operations")? {
        let op = operation(s, k, uid)?;
        if except != k.as_str() && op.wallet_id() == key && op.network == net && op.state.pending()
        {
            reserved.extend(
                op.review["inputs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(discovery::point),
            );
        }
    }
    Ok(reserved)
}
pub(crate) fn issue(index: u64) -> Result<u64> {
    check(
        index < SCAN_LIMIT - GAP,
        "bitcoin/discovery",
        "bitcoin address inventory is full",
    )?;
    Ok(index + 1)
}
pub(crate) async fn bind(h: &Host, key: &str, net: &str, receive: bool) -> Result<Value> {
    let state = h.read().await;
    active(&state)?;
    let w = wallet(&state, key)?;
    if receive {
        issue(w.issued[net].receive)?;
    }
    h.call("useChain", json!([net])).await;
    let identity = h.call("identity", json!([])).await;
    chain(&identity, net, w.chains.get(net))?;
    if !receive && w.chains.get(net).is_some() {
        return Ok(state);
    }
    let key = key.to_owned();
    let net = net.to_owned();
    let state = h
        .update(None, move |mut next| {
            active(&next)?;
            let w = wallet(&next, &key)?;
            chain(&identity, &net, w.chains.get(&net))?;
            if receive {
                next["wallets"][&key]["issued"][&net]["receive"] =
                    issue(w.issued[net.as_str()].receive)?.into();
            }
            next["wallets"][&key]["chains"][&net] = identity.clone();
            Ok(next)
        })
        .await;
    active(&state)?;
    Ok(state)
}
pub(crate) async fn open(h: &Host, w: &Wallet<'_>, net: &str) -> Value {
    h.call("openKeys", json!([w.entropy, net])).await
}
pub fn rule(name: &str, a: Value) -> Result<Value> {
    apply_rule(Rule::parse(name), a)
}

pub(crate) fn apply_rule(cmd: Rule, a: Value) -> Result<Value> {
    let net = text(&a["network"]);
    match cmd {
        Rule::ShieldedInvoice => {
            // Consume the supplied strings. Do not clone a large attachment
            // before the reader gets a chance to reject it.
            if !a.is_object() {
                return Err(Failure::new("invalid invoice request"));
            }
            let request = serde_json::from_value(a)
                .map_err(|_| Failure::new("invalid invoice request"))?;
            Ok(json!(crate::bitcoin_invoice::review(&request)?))
        }
        Rule::AddressSummary
        | Rule::CoreAmount
        | Rule::CoreAddressSummary
        | Rule::CoreUnspentOutput
        | Rule::CoreUnspent
        | Rule::CoreOutput
        | Rule::ProviderIdentity
        | Rule::WireHeader
        | Rule::WireTransaction
        | Rule::FundingOutputs
        | Rule::WirePackage
        | Rule::InputCoinbase
        | Rule::FeeTarget
        | Rule::FeeQuote
        | Rule::CoreKnownBroadcast
        | Rule::CoreConfirmedBroadcast
        | Rule::PublicationLimit
        | Rule::PublicationFile => crate::bitcoin_provider::run(cmd, &a),
        Rule::PayloadSize => crate::bitcoin_transaction::require(
            number(&a).is_some_and(|n| n <= crate::bitcoin_transaction::MAX_WEIGHT as u64),
            "invalid bitcoin inscription payload",
        )
        .map(|_| Value::Null),
        Rule::Destination => Ok(json!(crate::bitcoin_address::destination(
            net,
            text(&a["address"])
        )?)),
        Rule::TaprootOutput => crate::bitcoin_address::output(net, &a["outputKey"]),
        Rule::KeyAddress => crate::bitcoin_address::receive(net, &a["publicKey"]),
        Rule::PublicationBytes => check(
            a == true,
            "bitcoin/bytes",
            "publication bytes must be a Uint8Array",
        )
        .map(|_| Value::Null),
        Rule::Spends => crate::bitcoin_payment::spends(&a),
        Rule::RevealKeyId => {
            crate::bitcoin_transaction::require(id(&a), "invalid bitcoin publication operation id")
                .map(|_| Value::Null)
        }
        Rule::KeyRef => crate::bitcoin_types::KeyRef::parse(&a).map(|key| json!(key)),
        Rule::SignerOwner | Rule::SignerCurrent => {
            let reveal = a["inscription"] == true;
            if !NETWORKS.contains(&net) {
                return Err(Failure::new(if reveal {
                    "unsupported bitcoin inscription network"
                } else {
                    "unsupported bitcoin wallet network"
                }));
            }
            let pk = text(&a["walletPK"]);
            let matches = a["keyNetwork"] == net;
            if cmd == Rule::SignerOwner {
                crate::bitcoin_transaction::require(
                    matches
                        && a["available"] == true
                        && pk.len() == 66
                        && matches!(pk.get(..2), Some("02" | "03"))
                        && valid_hash(&pk[2..])
                        && crate::bitcoin_address::valid_key(pk),
                    if reveal {
                        "bitcoin inscription key owner mismatch"
                    } else {
                        "bitcoin wallet key owner mismatch"
                    },
                )?;
            } else {
                crate::bitcoin_transaction::require(
                    matches && a["keyPK"] == pk && (reveal || a["derived"] == pk),
                    if reveal {
                        "bitcoin inscription key owner changed"
                    } else {
                        "bitcoin wallet key owner changed"
                    },
                )?;
            }
            Ok(Value::Null)
        }
        Rule::Checkpoint => discovery::checkpoint(&a),
        Rule::DestinationAmount => discovery::destination_amount(&a),
        Rule::OrdinalNetwork => {
            if !NETWORKS.contains(&text(&a)) {
                return Err(Failure::new("bitcoin ord network required"));
            }
            Ok(Value::Null)
        }
        Rule::Maturity => discovery::maturity(&a),
        _ => Err(Failure::new("unknown bitcoin inventory rule")),
    }
}
pub async fn run(h: &Host, cmd: Command, a: Value) -> Result<Step> {
    let key = text(&a["walletId"]);
    let value = match cmd {
        Command::Wallets => {
            let s = h.read().await;
            active(&s)?;
            let ids = keys(&s, "wallets")?;
            ids.map(|k| Ok(wallet(&s, k)?.summary())).collect()
        }
        Command::CreateWallet | Command::RenameWallet | Command::SavingsWallet => {
            let savings = cmd == Command::SavingsWallet;
            if savings && a["create"] != true {
                let state = h.read().await;
                return Ok(Step::Done(
                    savings_wallet(&state)?.map_or(Value::Null, |w| w.summary()),
                ));
            }
            let create = cmd != Command::RenameWallet;
            let label = if create && a.get("name").is_none() {
                String::new()
            } else {
                name(&a["name"])?
            };
            let (key, record) = if create {
                let seed = h.call("randomHex", json!([16])).await;
                let key = format!("bitcoin-{}", text(&seed));
                let entropy = h.call("randomHex", json!([16])).await;
                let now = h.call("now", json!([])).await;
                let issued: serde_json::Map<_, _> = NETWORKS
                    .into_iter()
                    .map(|n| (n.into(), json!(Issued::default())))
                    .collect();
                let mut record = json!({"id":key,"entropy":entropy,"kind":"bip86","name":label,"createdAt":now,"chains":{},"issued":issued});
                if savings {
                    record["purpose"] = json!("savings");
                }
                (key, record)
            } else {
                (key.to_owned(), Value::Null)
            };
            let id = key.clone();
            let state = h
                .update(None, move |mut next| {
                    active(&next)?;
                    if create {
                        // Re-evaluate against every CAS candidate, including a
                        // concurrent creation and a lost reply on another device.
                        if savings && savings_wallet(&next)?.is_some() {
                            return Ok(next);
                        }
                        check(
                            next["wallets"].get(&id).is_none(),
                            "bitcoin/wallet",
                            "bitcoin wallet already exists",
                        )?;
                        next["wallets"][&id] = record.clone();
                    } else {
                        wallet(&next, &id)?;
                        next["wallets"][&id]["name"] = label.clone().into();
                    }
                    Ok(next)
                })
                .await;
            active(&state)?;
            if savings {
                let current = savings_wallet(&state)?.ok_or_else(|| {
                    Failure::coded("bitcoin/wallet", "savings wallet unavailable")
                })?;
                Ok(current.summary())
            } else {
                Ok(wallet(&state, &key)?.summary())
            }
        }
        Command::Address
        | Command::Utxos
        | Command::Inscriptions
        | Command::Balance
        | Command::Inventory => {
            let net = network(&a["network"])?;
            let state = bind(h, key, net, cmd == Command::Address).await?;
            let w = wallet(&state, key)?;
            let pk = open(h, &w, net).await;
            if cmd == Command::Address {
                let index = w.issued[net].receive - 1;
                let mut address = h.call("address", json!([{"change":0,"index":index}])).await;
                address["walletId"] = key.into();
                address["network"] = net.into();
                return Ok(Step::Done(address));
            }
            let scan = discovery::scan(h, &w, net).await?;
            let current = h.read().await;
            active(&current)?;
            check(
                current["revision"] == state["revision"],
                "bitcoin/changed",
                "bitcoin wallet changed during inventory",
            )?;
            return discovery::project(
                cmd,
                key,
                net,
                pk,
                scan.outputs,
                &reservations(&state, key, net, &a["uid"], &Value::Null)?,
            );
        }
        _ => crate::bitcoin_retirement::run(h, cmd, &a).await,
    }?;
    Ok(Step::Done(value))
}
