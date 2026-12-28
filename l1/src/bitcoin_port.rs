//! Synchronous WASM ABI. JS values stay typed and large byte buffers cross directly.
use super::bitcoin_data::{decode_hex, extract, Filters};
use super::bitcoin_read::{inscription, valid_hash, Failure, Outcome, Phase, Read, Selector};
use super::bitcoin_script::Bytes;
use super::bitcoin_wire::MAX_BYTES;
use crate::bitcoin_js::*;
use crate::bitcoin_projection::encode;
use wasm_bindgen::{prelude::*, JsCast};
use zeroize::Zeroizing;

fn raw(value: &JsValue) -> Result<Bytes, JsValue> {
    if value.is_string() {
        if !(1..=2 * MAX_BYTES).contains(&len(value)) {
            return Err(Failure::data("bitcoin wire hex required").into());
        }
        let hex = Zeroizing::new(value.as_string().unwrap());
        return Ok(decode_hex(hex.as_bytes()).map_err(Failure::data)?);
    }
    let source = value
        .dyn_ref::<Uint8Array>()
        .filter(|a| (1..=MAX_BYTES).contains(&a.byte_length()))
        .ok_or_else(|| Failure::data("bounded bitcoin wire bytes required"))?;
    let mut owned = Bytes::new(vec![0; source.byte_length()]);
    let buffer = wasm_bindgen::memory()
        .unchecked_ref::<Object>()
        .get("buffer")?;
    // This fixed view is used immediately by TypedArray.set, before any further WASM allocation.
    Uint8Array::view(&buffer, owned.as_mut_ptr() as usize, owned.len()).copy_from(source)?;
    Ok(owned)
}

// Identity consists of plain JSON. Preserve JS number/string spelling (including lone
// UTF-16 surrogates), reject non-JSON values, and order object keys at every level.
fn canonical_identity(value: &JsValue) -> Result<String, JsValue> {
    fn write(
        value: &JsValue,
        label: &str,
        out: &mut String,
        parents: &mut Vec<JsValue>,
    ) -> Result<(), JsValue> {
        if value.as_f64().is_some_and(|v| !v.is_finite()) {
            return Err(Failure::new(format!("{label} must be finite")).into());
        }
        if value.is_null()
            || value.is_string()
            || value.as_f64().is_some()
            || value.as_bool().is_some()
        {
            out.push_str(&quote(value));
            return Ok(());
        }
        if !value.is_object() || parents.contains(value) {
            return Err(Failure::new(format!("{label} must be json")).into());
        }
        parents.push(value.clone());
        if value.is_array() {
            out.push('[');
            for i in 0..len(value) {
                if i != 0 {
                    out.push(',');
                }
                if JsValue::from(i).js_in(value) {
                    write(
                        &Reflect::get(value, &i.into())?,
                        &format!("{label}[{i}]"),
                        out,
                        parents,
                    )?;
                }
            }
            out.push(']');
        } else {
            if !plain_object(value)? {
                return Err(Failure::new(format!("{label} must be plain json")).into());
            }
            out.push('{');
            let names = keys(value)?;
            names.sort();
            for (i, key) in names.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                out.push_str(&quote(&key));
                out.push(':');
                write(
                    &Reflect::get(value, &key)?,
                    &format!("{label}.{}", key.as_string().unwrap()),
                    out,
                    parents,
                )?;
            }
            out.push('}');
        }
        parents.pop();
        Ok(())
    }
    let mut out = String::new();
    write(value, "value", &mut out, &mut Vec::new())?;
    Ok(out)
}

struct Input<'a> {
    obj: &'a Object,
    keys: Vec<String>,
    read: bool,
}
impl<'a> Input<'a> {
    fn new(value: &'a JsValue, read: bool) -> Result<Self, JsValue> {
        let invalid = || {
            Self::error(
                read,
                "bitcoin data input required",
                "bitcoin data input required",
            )
        };
        if !plain_object(value)? {
            return Err(invalid().into());
        }
        let known: Vec<_> = keys(value)?
            .iter()
            .map(|key| key.as_string().unwrap())
            .collect();
        for key in &known {
            let allowed = match key.as_str() {
                "protocols" | "contentType" => true,
                "txid" | "blockHash" | "height" | "inscriptionId" | "network" => read,
                "transaction" | "block" => !read,
                _ => false,
            };
            if !allowed {
                return Err(if read {
                    Failure::new(format!("unknown bitcoin data input {key}"))
                } else {
                    invalid()
                }
                .into());
            }
        }
        Ok(Self {
            obj: value.unchecked_ref(),
            keys: known,
            read,
        })
    }
    fn get(&self, key: &str) -> Result<JsValue, JsValue> {
        if self.read && !self.keys.iter().any(|k| k == key) {
            return Ok(JsValue::UNDEFINED);
        }
        self.obj.get(key)
    }
    fn error(read: bool, lookup: &str, extract: &str) -> Failure {
        if read {
            Failure::new(lookup)
        } else {
            Failure::data(extract)
        }
    }
    fn filters(&self) -> Result<Filters, JsValue> {
        let protocols = self.get("protocols")?;
        let mut filters = Filters {
            ordinals: true,
            op_return: true,
            content_type: None,
        };
        if !protocols.is_undefined() {
            let invalid = || {
                Self::error(
                    self.read,
                    "invalid bitcoin data protocols",
                    "supported bitcoin data protocols required",
                )
            };
            if !protocols.is_array() || !(1..=2).contains(&len(&protocols)) {
                return Err(invalid().into());
            }
            filters.ordinals = false;
            filters.op_return = false;
            for protocol in elements(&protocols) {
                let protocol = protocol?;
                if protocol == "ordinals" && !filters.ordinals {
                    filters.ordinals = true;
                } else if protocol == "op_return" && !filters.op_return {
                    filters.op_return = true;
                } else {
                    return Err(invalid().into());
                }
            }
        }
        let mime = self.get("contentType")?;
        if !mime.is_undefined() {
            if !mime.is_string() || !(1..=1024).contains(&len(&mime)) {
                return Err(Self::error(
                    self.read,
                    "invalid bitcoin data content type",
                    "bitcoin content type filter required",
                )
                .into());
            }
            filters.content_type = Some(mime.unchecked_ref::<JsString>().iter().collect());
        }
        Ok(filters)
    }
}

#[wasm_bindgen]
pub fn bitcoin_extract(input: &JsValue, argc: usize) -> Result<JsValue, JsValue> {
    if argc != 1 {
        return Err(Failure::data("bitcoin data input required").into());
    }
    let input = Input::new(input, false)?;
    let transaction = input.get("transaction")?;
    let block = input.get("block")?;
    if transaction.is_undefined() == block.is_undefined() {
        return Err(Failure::data("provide exactly one bitcoin transaction or block").into());
    }
    let filters = input.filters()?;
    let is_block = !block.is_undefined();
    let wire = raw(if is_block { &block } else { &transaction })?;
    let data = extract(&wire, is_block, &filters).map_err(Failure::data)?;
    encode(&data)
}

fn lookup(input: &JsValue, decoder: &JsValue) -> Result<Read, JsValue> {
    let input = Input::new(input, true)?;
    let mut selected = None;
    for key in ["txid", "inscriptionId", "blockHash", "height"] {
        let v = input.get(key)?;
        if !v.is_undefined() && selected.replace((key, v)).is_some() {
            return Err(Failure::new("choose one transaction, inscription or block").into());
        }
    }
    let (key, v) =
        selected.ok_or_else(|| Failure::new("choose one transaction, inscription or block"))?;
    let network = input.get("network")?;
    if network != "MAINNET" && network != "REGTEST" {
        return Err(Failure::new("bitcoin data network required").into());
    }
    let selector = match key {
        "height" => Selector::Height(
            v.as_f64()
                .filter(|n| n.fract() == 0. && (0.0..=2147483647.).contains(n))
                .ok_or_else(|| Failure::new("invalid bitcoin block height"))? as u32,
        ),
        "inscriptionId" => (v.is_string() && (66..=75).contains(&len(&v)))
            .then(|| v.as_string())
            .flatten()
            .as_deref()
            .and_then(inscription)
            .ok_or_else(|| Failure::new("invalid bitcoin inscription id"))?,
        _ => {
            let id = (v.is_string() && len(&v) == 64)
                .then(|| v.as_string())
                .flatten()
                .filter(|s| valid_hash(s))
                .ok_or_else(|| Failure::new("invalid bitcoin data hash"))?;
            if key == "txid" {
                Selector::Tx(id)
            } else {
                Selector::Block(id)
            }
        }
    };
    Ok(Read::new(
        selector,
        network.as_string().unwrap(),
        input.filters()?,
        decoder.is_function(),
    )?)
}

#[wasm_bindgen]
pub struct BitcoinRead {
    read: Read,
    identity: JsValue,
    content: JsValue,
    decoded: JsValue,
}
#[wasm_bindgen]
impl BitcoinRead {
    #[wasm_bindgen(constructor)]
    pub fn new(input: &JsValue, decoder: &JsValue) -> Result<BitcoinRead, JsValue> {
        Ok(Self {
            read: lookup(input, decoder)?,
            identity: JsValue::UNDEFINED,
            content: JsValue::UNDEFINED,
            decoded: JsValue::UNDEFINED,
        })
    }
    #[wasm_bindgen(getter)]
    pub fn network(&self) -> String {
        self.read.network.clone()
    }
    pub fn request(&mut self) -> Result<JsValue, JsValue> {
        let (method, args) = match &self.read.phase {
            Phase::Identity | Phase::ConfirmIdentity => ("identity", vec![]),
            Phase::Height | Phase::ConfirmHeight => {
                let Selector::Height(n) = self.read.selector else {
                    unreachable!()
                };
                ("blockHash", vec![n.into()])
            }
            Phase::Transaction(id) | Phase::Delegate(id, _) => {
                ("rawTransaction", vec![id.as_str().into()])
            }
            Phase::Block(id) => ("rawBlock", vec![id.as_str().into()]),
            Phase::Decode => {
                let resolution = self.read.resolution();
                self.content = encode(resolution.delegate.as_ref().unwrap_or(&resolution.source))?;
                (
                    "decode",
                    vec![
                        self.content.unchecked_ref::<Object>().get("bytes")?,
                        resolution
                            .content()
                            .text(9)
                            .map_or(JsValue::NULL, Into::into),
                    ],
                )
            }
            Phase::Done => {
                return Ok(object([("method", "done".into()), ("value", self.project()?)]).into())
            }
        };
        Ok(object([("method", method.into()), ("args", array(args))]).into())
    }
    pub fn accept(&mut self, value: JsValue) -> Result<(), JsValue> {
        match self.read.phase {
            Phase::Identity => {
                self.identity = clone_value(&value)?;
                self.read.start();
            }
            Phase::Height | Phase::ConfirmHeight => self.read.height_hash(value.as_string())?,
            Phase::Transaction(_) | Phase::Delegate(..) | Phase::Block(_) => {
                self.read.wire(&raw(&value)?)?
            }
            Phase::Decode => {
                self.read.decoded(value.is_instance_of::<Uint8Array>())?;
                self.decoded = value;
            }
            Phase::ConfirmIdentity => {
                let current = canonical_identity(&value)?;
                let initial = canonical_identity(&self.identity)?;
                self.read.confirm(current == initial)?;
            }
            Phase::Done => return Err(Failure::new("bitcoin data read complete").into()),
        }
        Ok(())
    }
}
impl BitcoinRead {
    fn project(&self) -> Result<JsValue, JsValue> {
        let obj = match self.read.outcome.as_ref().unwrap() {
            Outcome::Raw(data) => encode(data)?.unchecked_into(),
            Outcome::Resolved(resolution) => {
                let resolved_type = resolution.content().resolved_type();
                let data = Array::new();
                if self.read.filters.matches(Some(resolved_type)) {
                    let content = self.content.clone();
                    let source = if resolution.delegate.is_some() {
                        encode(&resolution.source)?
                    } else {
                        content.clone()
                    };
                    let id = resolution.source.inscription_id();
                    data.push(&object([
                        ("protocol", "ordinals".into()),
                        ("inscriptionId", id.into()),
                        ("bytes", self.decoded.clone()),
                        ("contentType", resolved_type.into()),
                        ("contentEncoding", JsValue::NULL),
                        (
                            "resolution",
                            object([("source", source), ("content", content)]).into(),
                        ),
                    ]));
                }
                object([
                    ("type", "transaction".into()),
                    ("txid", resolution.source.txid.as_str().into()),
                    ("transactions", 1.into()),
                    ("data", data.into()),
                ])
            }
        };
        obj.set("network", &self.read.network.as_str().into());
        obj.set("chain", &self.identity);
        Ok(obj.into())
    }
}

/// Admit and snapshot each SDK field in enumeration order, before the next getter runs.
#[wasm_bindgen]
pub fn bitcoin_sdk_input(method: &str, input: &JsValue) -> Result<JsValue, JsValue> {
    let name = format!("bitcoin.{method}");
    let result = Object::new();
    let input = if input.is_undefined() {
        Object::new().into()
    } else {
        input.clone()
    };
    if !input.is_object() || input.is_array() {
        return Err(Failure::new(format!("{name}: input must be an object")).into());
    }
    if !plain_object(&input)? {
        return Err(Failure::new(format!("{name}: invalid ")).into());
    }
    let command = crate::bitcoin_types::Command::parse(method);
    if command.escrow() || command == crate::bitcoin_types::Command::FundEscrow {
        return crate::bitcoin_inventory_port::escrow_input(command, &input);
    }
    let missing_bytes = || Failure::new("bitcoin publication bytes must be a Uint8Array");
    for key in keys(&input)?.iter() {
        let k = key.as_string().unwrap();
        let field = crate::bitcoin_sdk::Field::for_method(method, &k)
            .ok_or_else(|| Failure::new(format!("{name}: unknown input {k}")))?;
        let value = Reflect::get(&input, &key)?;
        if value.is_undefined() {
            continue;
        }
        use crate::bitcoin_sdk::Field::*;
        let valid = match field {
            Text => value.is_string(),
            Network => value == "MAINNET" || value == "REGTEST",
            OperationId => value
                .as_string()
                .is_some_and(|s| crate::bitcoin_inventory::valid_id(&s)),
            InscriptionId => value
                .as_string()
                .is_some_and(|s| crate::bitcoin_sdk::inscription_id(&s)),
            Sats(min) => value.as_f64().is_some_and(|n| n.fract() == 0. && n >= min),
            FeeRate => value.as_f64().is_some_and(|n| n.is_finite() && n >= 0.001),
            Bytes => {
                let source = value.dyn_ref::<Uint8Array>().ok_or_else(missing_bytes)?;
                // Later option getters can mutate the caller's array. Bound it
                // before allocating, then retain only the bytes admitted here.
                crate::bitcoin_inventory::rule("payloadSize", source.byte_length().into())?;
                result.set(&k, Uint8Array::snapshot(source)?.as_ref());
                continue;
            }
            Outpoints if value.is_array() => {
                let items = elements(&value)
                    .enumerate()
                    .map(|(i, item)| {
                        let item = item?;
                        if item
                            .as_string()
                            .is_some_and(|s| crate::bitcoin_sdk::outpoint(&s))
                        {
                            Ok(item)
                        } else {
                            Err(JsValue::from(Failure::new(format!(
                                "{name}: invalid {k}[{i}]"
                            ))))
                        }
                    })
                    .collect::<Result<Array, _>>()?;
                result.set(&k, &items);
                continue;
            }
            Outpoints => false,
        };
        if !valid {
            return Err(Failure::new(format!("{name}: invalid {k}")).into());
        }
        result.set(&k, &value);
    }
    if method == "preparePublication" && result.get("bytes")?.is_undefined() {
        return Err(missing_bytes().into());
    }
    Ok(result.into())
}

#[wasm_bindgen]
pub fn bitcoin_request_network(
    explicit: &JsValue,
    session: &JsValue,
    configured: &JsValue,
) -> JsValue {
    [explicit, session]
        .into_iter()
        .find(|v| !v.is_null() && !v.is_undefined())
        .unwrap_or(configured)
        .clone()
}
