//! Typed asynchronous observations for an Esplora host. Configure endpoints,
//! deadlines and request admission outside this module. Only signed broadcasts
//! may be posted. All other provider requests are bounded public reads.
use super::{
    Activity, Checkpoint, Coin, Effect, Failure, Network, Output, Record, Reference, Reply, Result,
    Spend, Status, Task, Write,
};
use crate::{
    bitcoin_data::decode_hex,
    bitcoin_provider::{funding_outputs, FundingOutput},
    bitcoin_read::valid_hash,
    bitcoin_transaction::{hex, MAX_SATS},
    bitcoin_wire::MAX_BYTES,
};
use bitcoin::{
    address::NetworkUnchecked, consensus::deserialize, Address, Amount, BlockHash, OutPoint,
    ScriptBuf, Transaction, TxOut, Txid,
};
use glyphteck_effects::{Host, Machine, Step};
use serde::{
    de::{value::MapAccessDeserializer, DeserializeOwned, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use std::collections::{HashMap, HashSet};

pub enum Request {
    Select(Network),
    Read(Reference),
    Write {
        reference: Reference,
        expected: Option<String>,
        ciphertext: Vec<u8>,
    },
    Get {
        path: String,
        limit: usize,
    },
    Ord {
        path: String,
        limit: usize,
    },
    Broadcast {
        body: Vec<u8>,
    },
}

pub enum Response {
    Selected,
    Read(Option<Record>),
    Write(Write),
    Http { status: u16, bytes: Vec<u8> },
}

pub type Operation<T> = Machine<Request, Result<Response>, Result<T>>;
type Io = Host<Request, Result<Response>>;

/// Resolve only the transport. Provider errors return to the original command
/// so an ambiguous relay can still be checked and missing ord evidence stays
/// unknown. Dropping an operation aborts the command without reissuing it.
pub fn connect<T: 'static>(mut task: Task<T>) -> Operation<T> {
    Operation::new(move |io| async move {
        let mut reply = None;
        loop {
            match task.step(reply.take()).map_err(|_| invalid())? {
                Step::Done(result) => return result,
                Step::Request(effect) => reply = Some(resolve(&io, effect).await),
            }
        }
    })
}

fn invalid() -> Failure {
    Failure::coded("bitcoin/provider", "invalid bitcoin provider observation")
}

async fn get(io: &Io, path: String, limit: usize, optional: bool) -> Result<Option<Vec<u8>>> {
    let response = io.call(Request::Get { path, limit }).await?;
    match response {
        Response::Http { status: 404, .. } if optional => Ok(None),
        Response::Http { status: 200, bytes } if bytes.len() <= limit => Ok(Some(bytes)),
        _ => Err(invalid()),
    }
}

async fn required(io: &Io, path: String, limit: usize) -> Result<Vec<u8>> {
    get(io, path, limit, false).await?.ok_or_else(invalid)
}

// A JSON observation must be a named object. Serde's default derives also
// accept a positional array, which is not the provider's declared schema.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Fields<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Fields<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a bitcoin provider object")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                input: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(input)).map(Object)
            }
        }
        deserializer.deserialize_map(Fields(std::marker::PhantomData))
    }
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

fn hash<T: std::str::FromStr>(bytes: &[u8]) -> Result<T> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?.trim();
    if !valid_hash(text) {
        return Err(invalid());
    }
    text.parse().map_err(|_| invalid())
}

async fn block(io: &Io, block_hash: BlockHash) -> Result<Checkpoint> {
    #[derive(Deserialize)]
    struct Block {
        id: String,
        height: u32,
    }
    let bytes = required(io, format!("/block/{block_hash}"), MAX_BYTES).await?;
    let Object(block): Object<Block> = decode(&bytes)?;
    if block.id != block_hash.to_string() || block.height > 0x7fff_ffff {
        return Err(invalid());
    }
    Ok(Checkpoint {
        height: block.height,
        block_hash,
    })
}

async fn checkpoint(io: &Io) -> Result<Checkpoint> {
    let tip = required(io, "/blocks/tip/hash".into(), 128).await?;
    block(io, hash(&tip)?).await
}

#[derive(Deserialize)]
struct Placement {
    confirmed: bool,
    block_height: Option<u32>,
    block_hash: Option<String>,
}

impl Placement {
    // Ordinary outputs need confirmedness only. The coinbase branch must
    // have the actual depth before the wallet applies its maturity rule.
    async fn depth(&self, io: &Io, coinbase: bool, tip: &mut Option<Checkpoint>) -> Result<u32> {
        if !self.confirmed {
            return Ok(0);
        }
        if !coinbase {
            return Ok(1);
        }
        let height = self.block_height.ok_or_else(invalid)?;
        if tip.is_none() {
            *tip = Some(checkpoint(io).await?);
        }
        tip.and_then(|current| current.height.checked_sub(height))
            .and_then(|n| n.checked_add(1))
            .ok_or_else(invalid)
    }
}

#[derive(Deserialize)]
struct Observed {
    txid: String,
    status: Object<Placement>,
}

async fn status(io: &Io, id: Txid) -> Result<Option<Status>> {
    // The status route alone can conflate missing and unconfirmed.
    let Some(bytes) = get(io, format!("/tx/{id}"), MAX_BYTES, true).await? else {
        return Ok(None);
    };
    let Object(observed): Object<Observed> = decode(&bytes)?;
    if observed.txid != id.to_string() {
        return Err(invalid());
    }
    if !observed.status.0.confirmed {
        return Ok(Some(Status::Pending));
    }
    let claimed = observed.status.0.block_hash.ok_or_else(invalid)?;
    let current = block(io, hash(claimed.as_bytes())?).await?;
    Ok(Some(Status::Confirmed(current)))
}

async fn transaction_bytes(io: &Io, id: Txid) -> Result<crate::bitcoin_script::Bytes> {
    let text = required(io, format!("/tx/{id}/hex"), MAX_BYTES * 2).await?;
    decode_hex(text.trim_ascii()).map_err(Failure::new)
}

async fn transaction(io: &Io, id: Txid) -> Result<Transaction> {
    let raw = transaction_bytes(io, id).await?;
    let tx: Transaction = deserialize(&raw).map_err(|_| invalid())?;
    if tx.compute_txid() != id {
        return Err(invalid());
    }
    Ok(tx)
}

async fn activity(io: &Io, address: &str) -> Result<Activity> {
    #[derive(Deserialize)]
    struct Counts {
        tx_count: u64,
    }
    #[derive(Deserialize)]
    struct Row {
        address: String,
        chain_stats: Object<Counts>,
        mempool_stats: Object<Counts>,
    }
    let bytes = required(io, format!("/address/{address}"), MAX_BYTES).await?;
    let Object(row): Object<Row> = decode(&bytes)?;
    if row.address != address {
        return Err(invalid());
    }
    Ok(Activity {
        confirmed: row.chain_stats.0.tx_count,
        pending: row.mempool_stats.0.tx_count,
    })
}

async fn unspent(io: &Io, address: &str) -> Result<Vec<Coin>> {
    #[derive(Deserialize)]
    struct Row {
        txid: String,
        vout: u32,
        value: u64,
        status: Object<Placement>,
    }
    let bytes = required(io, format!("/address/{address}/utxo"), MAX_BYTES).await?;
    let rows: Vec<Object<Row>> = decode(&bytes)?;
    if rows.len() > 10_000 {
        return Err(invalid());
    }
    // Addresses here are derived by the admitted signer on the selected
    // network. Comparing the previous script also binds the provider's row.
    let script = address
        .parse::<Address<NetworkUnchecked>>()
        .map_err(|_| invalid())?
        .assume_checked()
        .script_pubkey();
    let mut seen = HashSet::new();
    let mut requested = Vec::with_capacity(rows.len());
    let mut claims = HashMap::<Txid, Vec<FundingOutput>>::new();
    for Object(row) in rows {
        let id = hash(row.txid.as_bytes())?;
        let point = OutPoint::new(id, row.vout);
        if !seen.insert(point) || !(1..=MAX_SATS).contains(&row.value) {
            return Err(invalid());
        }
        claims.entry(id).or_default().push(FundingOutput {
            vout: row.vout,
            value: row.value,
        });
        requested.push((point, row));
    }
    let mut coins = Vec::with_capacity(requested.len());
    let mut tip = None;
    let mut verified = HashMap::new();
    for (point, row) in requested {
        if let Some(outputs) = claims.remove(&point.txid) {
            let raw = transaction_bytes(io, point.txid).await?;
            let coinbase = funding_outputs(&raw, &row.txid, script.as_bytes(), &outputs)?;
            verified.insert(point.txid, coinbase);
        }
        let coinbase = *verified.get(&point.txid).ok_or_else(invalid)?;
        let confirmations = row.status.0.depth(io, coinbase, &mut tip).await?;
        coins.push(Coin {
            outpoint: point,
            value_sats: row.value,
            coinbase,
            confirmations,
        });
    }
    Ok(coins)
}

async fn output(io: &Io, point: OutPoint) -> Result<Output> {
    #[derive(Deserialize)]
    struct Input {
        is_coinbase: bool,
    }
    #[derive(Deserialize)]
    struct Destination {
        value: u64,
        scriptpubkey: String,
    }
    #[derive(Deserialize)]
    struct Detail {
        txid: String,
        status: Object<Placement>,
        vin: Vec<Object<Input>>,
        vout: Vec<Object<Destination>>,
    }
    #[derive(Deserialize)]
    struct Spending {
        spent: bool,
        txid: Option<String>,
    }
    let path = format!("/tx/{}", point.txid);
    let Object(tx): Object<Detail> = decode(&required(io, path.clone(), MAX_BYTES).await?)?;
    if tx.txid != point.txid.to_string() || tx.vin.is_empty() {
        return Err(invalid());
    }
    let index = point.vout as usize;
    let Object(source) = tx.vout.get(index).ok_or_else(invalid)?;
    if source.value > MAX_SATS {
        return Err(invalid());
    }
    let script_pubkey = ScriptBuf::from_hex(&source.scriptpubkey).map_err(|_| invalid())?;
    let spends: Vec<Object<Spending>> =
        decode(&required(io, format!("{path}/outspends"), MAX_BYTES).await?)?;
    let Object(spending) = spends.get(index).ok_or_else(invalid)?;
    let spend = match (&spending.txid, spending.spent) {
        (None, false) => Spend::Unspent,
        (None, true) => Spend::Spent(None),
        (Some(id), true) => Spend::Spent(Some(hash(id.as_bytes())?)),
        _ => return Err(invalid()),
    };
    let coinbase = tx.vin.iter().any(|Object(row)| row.is_coinbase);
    if coinbase && tx.vin.len() != 1 {
        return Err(invalid());
    }
    let confirmations = tx.status.0.depth(io, coinbase, &mut None).await?;
    Ok(Output {
        output: TxOut {
            value: Amount::from_sat(source.value),
            script_pubkey,
        },
        coinbase,
        confirmations,
        spend,
    })
}

async fn resolve(io: &Io, effect: Effect) -> Result<Reply> {
    Ok(match effect {
        Effect::Select(network) => match io.call(Request::Select(network)).await? {
            Response::Selected => Reply::Selected,
            _ => return Err(invalid()),
        },
        Effect::Read(reference) => match io.call(Request::Read(reference)).await? {
            Response::Read(record) => Reply::Read(record),
            _ => return Err(invalid()),
        },
        Effect::Write {
            reference,
            expected,
            ciphertext,
        } => {
            let request = Request::Write {
                reference,
                expected,
                ciphertext,
            };
            match io.call(request).await? {
                Response::Write(outcome) => Reply::Write(outcome),
                _ => return Err(invalid()),
            }
        }
        Effect::BlockHash(height) => {
            let bytes = required(io, format!("/block-height/{height}"), 128).await?;
            Reply::BlockHash(hash(&bytes)?)
        }
        Effect::Checkpoint => Reply::Checkpoint(checkpoint(io).await?),
        Effect::Activity(address) => Reply::Activity(activity(io, &address).await?),
        Effect::Unspent(address) => Reply::Unspent(unspent(io, &address).await?),
        Effect::Output(point) => Reply::Output(output(io, point).await?),
        Effect::Status(id) => Reply::Status(status(io, id).await?),
        Effect::Transaction(id) => Reply::Transaction(transaction(io, id).await?),
        Effect::Ord { path, limit } => match io.call(Request::Ord { path, limit }).await? {
            Response::Http { status: 200, bytes } if bytes.len() <= limit => {
                Reply::Ord(Some(bytes))
            }
            Response::Http { .. } => Reply::Ord(None),
            _ => return Err(invalid()),
        },
        Effect::Broadcast(bytes) => {
            let tx: Transaction = deserialize(&bytes).map_err(|_| invalid())?;
            let request = Request::Broadcast {
                body: hex(&bytes).into_bytes(),
            };
            match io.call(request).await? {
                Response::Http { status: 200, bytes } if bytes.len() <= 128 => {
                    let id = hash(&bytes)?;
                    if tx.compute_txid() != id {
                        return Err(invalid());
                    }
                    Reply::Broadcast(id)
                }
                _ => return Err(invalid()),
            }
        }
    })
}
