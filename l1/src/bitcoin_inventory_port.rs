//! Inventory contains persisted JS text, including any UTF-16 code unit, and
//! binary64 fee rates. Read the actual primitives. Keep string contents in
//! JSON's escaped spelling so even a lone surrogate survives an unrelated CAS.
use crate::{
    bitcoin_machine::{Machine, Step},
    bitcoin_read::Failure,
    bitcoin_types::Rule,
};
use serde_json::{json, Map, Number, Value};
use wasm_bindgen::{prelude::*, JsCast};

use crate::bitcoin_js::{
    array, elements, keys, object, plain_object, quote, Array, JsString, Object, Reflect,
};
use js_sys::JSON;
fn quoted_contents(value: &JsValue) -> String {
    let mut literal = quote(value);
    literal.pop();
    literal.remove(0);
    literal
}
fn read_value(input: &JsValue, depth: usize, strict: bool) -> Result<Value, JsValue> {
    if depth > 128 {
        return Err(Failure::new("invalid bitcoin inventory data").into());
    }
    if input.is_string() {
        return Ok(quoted_contents(input).into());
    }
    if let Some(b) = input.as_bool() {
        return Ok(b.into());
    }
    if let Some(n) = input.as_f64() {
        if strict && !n.is_finite() {
            return Err(Failure::new("bitcoin review must be finite").into());
        }
        return Ok(if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0 {
            (n as i64).into()
        } else {
            Number::from_f64(n).map_or(Value::Null, Value::Number)
        });
    }
    if Array::is_array(input) {
        return elements(input)
            .map(|v| read_value(&v?, depth + 1, strict))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array);
    }
    if input.is_object() && !input.is_null() {
        if strict && !plain_object(input)? {
            return Err(Failure::new("bitcoin review must be plain json").into());
        }
        let mut fields = Map::new();
        for key in keys(input)?.iter() {
            let child = Reflect::get(input, &key)?;
            if strict || !child.is_undefined() {
                fields.insert(
                    quoted_contents(&key),
                    read_value(&child, depth + 1, strict)?,
                );
            }
        }
        return Ok(Value::Object(fields));
    }
    if strict && !input.is_null() {
        return Err(Failure::new("bitcoin review must be json").into());
    }
    Ok(Value::Null)
}
fn exported_text(s: &str) -> Result<JsValue, JsValue> {
    if s.contains('\\') {
        JSON::parse(&format!("\"{s}\""))
    } else {
        Ok(s.into())
    }
}
fn output(v: &Value) -> Result<JsValue, JsValue> {
    Ok(match v {
        Value::String(s) => exported_text(s)?,
        Value::Array(rows) => rows
            .iter()
            .map(output)
            .collect::<Result<Array, _>>()?
            .into(),
        Value::Object(fields) => {
            let entries = fields
                .iter()
                .map(|(key, field)| Ok(array([exported_text(key)?, output(field)?])))
                .collect::<Result<Array, JsValue>>()?;
            js_sys::Object::from_entries(&entries)?.into()
        }
        Value::Number(n) => n.as_f64().expect("finite JSON number").into(),
        Value::Bool(b) => (*b).into(),
        Value::Null => JsValue::NULL,
    })
}
pub(crate) fn escrow_input(
    command: crate::bitcoin_types::Command,
    input: &JsValue,
) -> Result<JsValue, JsValue> {
    let value = read_value(input, 0, true)?;
    crate::bitcoin_escrow::admit_request(command, &value)?;
    output(&value)
}
fn js_text(s: &str) -> JsString {
    JSON::parse(&format!("\"{s}\""))
        .expect("canonical JSON string")
        .unchecked_into()
}
pub(crate) fn text_length(s: &str) -> usize {
    js_text(s).length() as usize
}
pub(crate) fn trimmed_name(s: &str) -> Option<String> {
    let text = js_text(s).trim();
    (text.length() <= 64).then(|| quoted_contents(&text))
}

#[wasm_bindgen]
pub struct BitcoinInventory(Machine);
#[wasm_bindgen]
impl BitcoinInventory {
    #[wasm_bindgen(constructor)]
    pub fn new(command: String, input: &JsValue) -> Result<BitcoinInventory, JsValue> {
        use crate::bitcoin_types::Command;
        let command = Command::parse(&command);
        let strict = command.escrow()
            || matches!(
                command,
                Command::FundEscrow
                    | Command::SendPayment
                    | Command::SendInscriptionTransfer
                    | Command::Publish
                    | Command::PaymentSign
                    | Command::PaymentVerify
                    | Command::RevealSign
                    | Command::RevealVerify
                    | Command::RevealFunding
            );
        Ok(Self(Machine::start(command, read_value(input, 0, strict)?)))
    }
    pub fn next(&mut self, response: &JsValue) -> Result<JsValue, JsValue> {
        let observed = if response.is_undefined() {
            None
        } else {
            Some(read_value(response, 0, false)?)
        };
        let result = match self.0.step(observed)? {
            Step::Request(request) => return output(&request),
            Step::Done(value) => output(&value)?,
            Step::Inscriptions(list) => {
                use crate::bitcoin_projection::encode;
                let items = Array::new();
                for group in list.groups {
                    let ids = encode(&group.ids())?;
                    for item in group.items() {
                        let item = output(&item)?;
                        item.unchecked_ref::<Object>()
                            .set("coLocatedInscriptionIds", &ids);
                        items.push(&item);
                    }
                }
                object([
                    ("complete", list.unknown_outpoints.is_empty().into()),
                    ("items", items.into()),
                    ("unknownOutpoints", output(&json!(list.unknown_outpoints))?),
                ])
                .into()
            }
        };
        Ok(object([("method", "done".into()), ("value", result)]).into())
    }
    pub fn mutate(&self, state: &JsValue, now: f64) -> Result<JsValue, JsValue> {
        output(&self.0.mutate_at(read_value(state, 0, false)?, now as u64)?)
    }
}
// Bound the four strings in JS before copying them into wasm. Read each
// property once. The typed rule owns field names and all invoice semantics.
fn invoice_input(input: &JsValue) -> Result<Value, JsValue> {
    let invalid = || JsValue::from(Failure::new("invalid invoice request"));
    if !plain_object(input)? {
        return Err(invalid());
    }
    let names = keys(input)?;
    if names.length() != 4 {
        return Err(invalid());
    }
    let string = |value: &JsValue| {
        if !value.is_string()
            || value.unchecked_ref::<JsString>().length() as usize
                > 2 * crate::bitcoin_invoice::MAX_INVOICE_BYTES
        {
            return Err(invalid());
        }
        value.as_string().ok_or_else(invalid)
    };
    let mut fields = Map::new();
    for key in names.iter() {
        fields.insert(string(&key)?, string(&Reflect::get(input, &key)?)?.into());
    }
    Ok(Value::Object(fields))
}

#[wasm_bindgen]
pub fn bitcoin_inventory_rule(command: &str, input: &JsValue) -> Result<JsValue, JsValue> {
    let rule = Rule::parse(command);
    let value = match rule {
        Rule::ShieldedInvoice => invoice_input(input)?,
        _ => read_value(input, 0, false)?,
    };
    output(&crate::bitcoin_inventory::apply_rule(rule, value)?)
}
