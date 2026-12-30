use super::{
    host::{decode, invalid, now},
    io::Driver,
    Effect as Request, Failure, Reply as Response, Result,
};
pub use crate::bitcoin_store::{Record, Reference};
use crate::{
    bitcoin_machine::Machine,
    bitcoin_store::{Command, Effect, Output, Reply},
    bitcoin_transaction::{bytes, hex, MAX_WEIGHT},
    effects::Step,
};
use serde_json::Value;
use zeroize::Zeroizing;

/// A conflict means this write definitely did not apply. A lost response
/// after dispatch must be Unknown so the store checks the exact ciphertext.
pub enum Write {
    Applied,
    Conflict,
    Unknown,
}

/// A versioned object store. Reads must distinguish absence from a failed
/// request. All bytes crossing this boundary are encrypted by the wallet.
pub trait Storage {
    fn read(&mut self, reference: &Reference) -> Result<Option<Record>>;

    /// Atomic compare and swap. None means create only. Return Applied only
    /// after durable commit, and Err only for a definite local failure.
    fn write(
        &mut self,
        reference: &Reference,
        expected: Option<&str>,
        ciphertext: Vec<u8>,
    ) -> Result<Write>;
}

fn parse(bytes: Vec<u8>) -> Result<Value> {
    serde_json::from_slice(&Zeroizing::new(bytes))
        .map_err(|_| Failure::new("invalid bitcoin wallet document"))
}

fn encode(value: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| invalid())
}

impl Driver {
    pub(super) async fn persist(
        &self,
        machine: &Machine,
        method: &str,
        arg: Value,
    ) -> Result<Value> {
        let command = match method {
            "read" => Command::Read,
            "update" => Command::Update(decode(arg["expectedRevision"].clone())?),
            "putDocument" => Command::PutDocument(encode(&arg)?),
            "readDocument" => Command::ReadDocument(decode(arg)?),
            "putHex" if arg == "" => Command::PutBlob(Vec::new()),
            "putHex" => Command::PutBlob(bytes(&arg, MAX_WEIGHT, "invalid bitcoin payload")?),
            "blobHex" => Command::ReadBlob(decode(arg)?),
            _ => return Err(invalid()),
        };
        let mut store = self.session.store.operation(command);
        let mut reply = None;
        loop {
            let effect = match store.step(reply.take()).map_err(|_| invalid())? {
                Step::Done(result) => {
                    return match result? {
                        Output::Bytes(bytes) if method == "blobHex" => {
                            Ok(hex(&Zeroizing::new(bytes)).into())
                        }
                        Output::Bytes(bytes) => parse(bytes),
                        other => serde_json::to_value(other).map_err(|_| invalid()),
                    };
                }
                Step::Request(effect) => effect,
            };
            reply = Some(match effect {
                Effect::Read { reference } => match self.io.call(Request::Read(reference)).await? {
                    Response::Read(record) => Reply::Read(record),
                    _ => return Err(invalid()),
                },
                Effect::Write {
                    reference,
                    version,
                    bytes,
                } => {
                    let request = Request::Write {
                        reference,
                        expected: version,
                        ciphertext: bytes,
                    };
                    match self.io.call(request).await? {
                        Response::Write(Write::Applied) => Reply::Applied,
                        Response::Write(Write::Conflict) => Reply::Conflict,
                        Response::Write(Write::Unknown) => Reply::Unknown,
                        _ => return Err(invalid()),
                    }
                }
                Effect::Mutate { bytes } => {
                    // A failed CAS must re-evaluate expiry against the new time.
                    let changed = machine.mutate_at(parse(bytes)?, now()?)?;
                    Reply::Mutated(encode(&changed)?)
                }
                Effect::Remove { .. } => return Err(invalid()),
            });
        }
    }
}
