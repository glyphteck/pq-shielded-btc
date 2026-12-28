//! The local signer and the plaintext manifest never enter a host callback.
use super::{Failure, KeyRef, Result, Wallet};
use crate::{
    bitcoin_address,
    bitcoin_data::decode_hex,
    bitcoin_keys::DirectKeys,
    bitcoin_machine::{Machine, Step},
    bitcoin_transaction::{bytes, hex},
    bitcoin_types::Command,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub(super) fn invalid() -> Failure {
    Failure::new("invalid bitcoin wallet effect")
}

pub(super) fn decode<T: DeserializeOwned>(v: Value) -> Result<T> {
    serde_json::from_value(v).map_err(|_| invalid())
}

pub(super) fn text(value: &Value) -> Result<&str> {
    value.as_str().ok_or_else(invalid)
}

pub(super) fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| elapsed.as_millis().try_into().ok())
        .ok_or_else(|| Failure::new("bitcoin wallet clock unavailable"))
}

fn random(bytes: &mut [u8]) -> Result<()> {
    getrandom::getrandom(bytes).map_err(|_| Failure::new("bitcoin wallet entropy unavailable"))
}

fn public_key(keys: &DirectKeys, key: KeyRef) -> Result<String> {
    keys.address_pk(key.change, key.index)
        .map(|pk| hex(&pk))
        .ok_or_else(invalid)
}

fn address(keys: &DirectKeys, net: &str, reference: &Value) -> Result<Value> {
    let key = KeyRef::parse(reference)?;
    let public = Value::String(public_key(keys, key)?);
    let mut row = bitcoin_address::receive(net, &public)?;
    row["keyRef"] = reference.clone();
    row["publicKey"] = public;
    Ok(row)
}

fn sign(keys: &DirectKeys, method: &str, digest: &Value, reference: &Value) -> Result<Value> {
    let hash = bytes(digest, 32, "invalid bitcoin signing digest")?;
    let digest = hash.as_slice().try_into().map_err(|_| invalid())?;
    let (key, id) = if method == "signPayment" {
        (KeyRef::parse(reference)?, None)
    } else {
        (KeyRef::default(), Some(text(reference)?))
    };
    let mut aux = Zeroizing::new([0; 32]);
    random(aux.as_mut())?;
    let sig = keys
        .sign(key.change, key.index, id, digest, &aux)
        .ok_or_else(|| Failure::new("bitcoin signing key unavailable"))?;
    Ok(hex(&sig).into())
}

impl Wallet<'_> {
    pub(super) fn command<T: DeserializeOwned>(
        &mut self,
        command: Command,
        input: Value,
    ) -> Result<T> {
        decode(self.drive(command, input)?)
    }

    fn drive(&mut self, command: Command, mut input: Value) -> Result<Value> {
        input["uid"] = self.namespace.into();
        let mut machine = Machine::start(command, input);
        let mut keys = None;
        let mut broadcast_error = None;
        let mut reply = None;
        loop {
            let mut request = match machine.step(reply.take())? {
                Step::Done(value) => return Ok(value),
                Step::Request(request) => request,
                Step::Inscriptions(list) => return Ok(list.into_value()),
            };
            let Value::Array(mut args) = request["args"].take() else {
                return Err(invalid());
            };
            let method = text(&request["method"])?;
            if command == Command::OrdinalCoverage {
                // An unavailable index observation makes membership unknown.
                // The journal alone decides whether that permits the operation.
                reply = Some(match self.observe(method, &args) {
                    Ok(v) if method == "transactionStatus" => json!({"value": v}),
                    Ok(v) => v,
                    Err(_) => Value::Null,
                });
                continue;
            }
            let signer = || keys.as_ref().ok_or_else(invalid);
            let value = match (method, args.as_mut_slice()) {
                ("read", []) => self.persist(&machine, method, Value::Null)?,
                ("update" | "putDocument" | "readDocument" | "putHex" | "blobHex", [arg]) => {
                    self.persist(&machine, method, arg.take())?
                }
                ("now", []) => now()?.into(),
                ("escrowChat" | "signEscrowProof" | "verifyEscrowProof", _) => {
                    return Err(Failure::coded(
                        "bitcoin/escrow",
                        "escrow requires an account proof host",
                    ))
                }
                ("randomHex", [length]) => {
                    let mut seed = Zeroizing::new(vec![0; decode(length.take())?]);
                    random(&mut seed)?;
                    hex(&seed).into()
                }
                ("useChain", [network]) if network.as_str() == Some(self.network) => Value::Null,
                ("useChain", _) => {
                    return Err(Failure::coded(
                        "bitcoin/network",
                        "wrong bitcoin wallet network",
                    ))
                }
                ("openKeys", [entropy, network]) if network.as_str() == Some(self.network) => {
                    let Value::String(encoded) = entropy.take() else {
                        return Err(invalid());
                    };
                    let seed =
                        decode_hex(Zeroizing::new(encoded).as_bytes()).map_err(Failure::new)?;
                    let opened =
                        DirectKeys::from_entropy(&seed, self.network, &self.store.application)
                            .ok_or_else(invalid)?;
                    let pk = public_key(&opened, KeyRef::default())?;
                    keys = Some(opened);
                    pk.into()
                }
                ("closeKeys", []) => {
                    keys = None;
                    Value::Null
                }
                ("address", [key]) => address(signer()?, self.network, key)?,
                ("addressSummaries", [refs]) => {
                    let mut rows = Vec::new();
                    for key in refs.as_array().ok_or_else(invalid)? {
                        let derived = address(signer()?, self.network, key)?;
                        let usage = self.summary(text(&derived["address"])?)?;
                        rows.push(json!({"derived": derived, "usage": usage}));
                    }
                    rows.into()
                }
                ("classifyOutputs", [outputs]) => self.drive(
                    Command::OrdinalCoverage,
                    json!({"configured": true, "outputs": outputs.take()}),
                )?,
                ("publicKey", [id]) => {
                    hex(&signer()?.reveal_pk(text(id)?).ok_or_else(invalid)?).into()
                }
                ("signPayment" | "signReveal", [digest, key]) => {
                    sign(signer()?, method, digest, key)?
                }
                ("broadcastAttempt", [wire]) => match self.relay(wire) {
                    Ok(reply) => reply,
                    Err(e) => {
                        // Give the journal a chance to authenticate a lost reply.
                        broadcast_error = Some(e);
                        json!({})
                    }
                },
                ("throwBroadcastError", []) => {
                    return Err(broadcast_error.take().ok_or_else(invalid)?)
                }
                ("resume", [id]) => self.drive(Command::Resume, json!({"operationId": id}))?,
                ("yieldWork", []) => {
                    std::thread::yield_now();
                    Value::Null
                }
                _ => self.observe(method, &args)?,
            };
            reply = Some(value);
        }
    }
}
