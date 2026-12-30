use super::{
    host::{decode, invalid, text},
    io::Driver,
    Effect, Failure, Outpoint, Reply, Result,
};
use crate::{
    bitcoin_inventory::rule,
    bitcoin_transaction::{bytes, hex, MAX_WEIGHT},
    bitcoin_wire::MAX_BYTES,
};
use bitcoin::{consensus::encode::serialize_hex, BlockHash, OutPoint, Transaction, TxOut, Txid};
use serde_json::{json, Value};

#[derive(Clone, Copy)]
pub struct Checkpoint {
    pub height: u32,
    pub block_hash: BlockHash,
}

impl Checkpoint {
    fn wire(self) -> Value {
        json!({"height": self.height, "blockHash": self.block_hash.to_string()})
    }
}

pub enum Status {
    Pending,
    Confirmed(Checkpoint),
}

pub struct Activity {
    pub confirmed: u64,
    pub pending: u64,
}

pub struct Coin {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    pub coinbase: bool,
    pub confirmations: u32,
}

pub enum Spend {
    Unspent,
    Spent(Option<Txid>),
}

pub struct Output {
    pub output: TxOut,
    pub coinbase: bool,
    pub confirmations: u32,
    pub spend: Spend,
}

/// Observations only. The provider has no signing or storage capability.
/// Return an error for incomplete results. A missing transaction is distinct
/// from an unavailable endpoint. Use one network for the entire session.
pub trait Chain {
    fn block_hash(&mut self, height: u32) -> Result<BlockHash>;
    fn checkpoint(&mut self) -> Result<Checkpoint>;
    fn activity(&mut self, address: &str) -> Result<Activity>;
    fn unspent(&mut self, address: &str) -> Result<Vec<Coin>>;
    fn output(&mut self, point: OutPoint) -> Result<Output>;
    fn transaction(&mut self, txid: Txid) -> Result<Transaction>;
    fn status(&mut self, txid: Txid) -> Result<Option<Status>>;
    /// Return the recursive ord endpoint's JSON bytes, or None if unavailable.
    /// Enforce the byte bound while reading a remote response.
    fn ord(&mut self, path: &str, limit: usize) -> Result<Option<Vec<u8>>>;
    /// Relay exactly these signed bytes. A returned ID is not a confirmation.
    fn broadcast(&mut self, signed: &[u8]) -> Result<Txid>;
}

fn txid(value: &Value) -> Result<Txid> {
    text(value)?.parse().map_err(|_| invalid())
}

impl Driver {
    async fn block_hash(&self, height: u32) -> Result<BlockHash> {
        match self.io.call(Effect::BlockHash(height)).await? {
            Reply::BlockHash(hash) => Ok(hash),
            _ => Err(invalid()),
        }
    }

    pub(super) async fn identity(&self, network: &str) -> Result<Value> {
        let genesis = self.block_hash(0).await?;
        let anchor = self.block_hash(1).await?;
        rule(
            "providerIdentity",
            json!({
                "network": network,
                "genesisHash": genesis.to_string(),
                "anchorHash": anchor.to_string()
            }),
        )
    }

    pub(super) async fn summary(&self, address: &str) -> Result<Value> {
        let Reply::Activity(usage) = self.io.call(Effect::Activity(address.to_owned())).await?
        else {
            return Err(invalid());
        };
        rule(
            "addressSummary",
            json!({"chainTxCount": usage.confirmed, "mempoolTxCount": usage.pending}),
        )
    }

    async fn unspent(&self, address: String) -> Result<Value> {
        let Reply::Unspent(coins) = self.io.call(Effect::Unspent(address)).await? else {
            return Err(invalid());
        };
        let mut rows = Vec::new();
        for coin in coins {
            let row = rule(
                "coreUnspentOutput",
                json!({
                    "coinbase": coin.coinbase, "confirmations": coin.confirmations,
                    "entry": {"txid": coin.outpoint.txid.to_string(), "vout": coin.outpoint.vout, "valueSats": coin.value_sats}
                }),
            )?;
            if !row.is_null() {
                rows.push(row);
            }
        }
        Ok(Value::Array(rows))
    }

    async fn output(&self, point: OutPoint) -> Result<Value> {
        let Reply::Output(observed) = self.io.call(Effect::Output(point)).await? else {
            return Err(invalid());
        };
        let mature = rule(
            "maturity",
            json!({"coinbase": observed.coinbase, "confirmations": observed.confirmations}),
        )?;
        let mut row = json!({
            "valueSats": observed.output.value.to_sat(), "script": hex(observed.output.script_pubkey.as_bytes()),
            "confirmed": observed.confirmations > 0, "mature": mature,
            "spent": matches!(observed.spend, Spend::Spent(_))
        });
        if let Spend::Spent(Some(id)) = observed.spend {
            row["spendingTxid"] = id.to_string().into();
        }
        Ok(row)
    }

    pub(super) async fn relay(&self, wire: &Value) -> Result<Value> {
        let signed = bytes(wire, MAX_WEIGHT, "invalid signed bitcoin transaction")?;
        let Reply::Broadcast(id) = self.io.call(Effect::Broadcast(signed)).await? else {
            return Err(invalid());
        };
        Ok(json!({"txid": id.to_string()}))
    }

    pub(super) async fn observe(&self, method: &str, args: &[Value]) -> Result<Value> {
        match method {
            "checkpoint" => match self.io.call(Effect::Checkpoint).await? {
                Reply::Checkpoint(tip) => Ok(tip.wire()),
                _ => Err(invalid()),
            },
            "unspentBatch" => {
                let addresses: Vec<String> = decode(args[0].clone())?;
                let mut rows = Vec::with_capacity(addresses.len());
                for address in addresses {
                    rows.push(self.unspent(address).await?);
                }
                Ok(rows.into())
            }
            "outputs" => {
                let points: Vec<Outpoint> = decode(args[0].clone())?;
                let mut rows = Vec::with_capacity(points.len());
                for point in points {
                    let txid = point.txid.parse().map_err(|_| invalid())?;
                    rows.push(self.output(OutPoint::new(txid, point.output_index)).await?);
                }
                Ok(rows.into())
            }
            "output" => {
                self.output(OutPoint::new(txid(&args[0])?, decode(args[1].clone())?))
                    .await
            }
            "transactionStatus" => {
                let Reply::Status(observed) = self.io.call(Effect::Status(txid(&args[0])?)).await?
                else {
                    return Err(invalid());
                };
                Ok(match observed {
                    None => Value::Null,
                    Some(Status::Pending) => json!({"confirmed": false}),
                    Some(Status::Confirmed(block)) => {
                        let mut status = block.wire();
                        status["confirmed"] = true.into();
                        status
                    }
                })
            }
            "rawTransaction" => {
                let id = txid(&args[0])?;
                let Reply::Transaction(tx) = self.io.call(Effect::Transaction(id)).await? else {
                    return Err(invalid());
                };
                if tx.total_size() > MAX_BYTES || tx.compute_txid() != id {
                    return Err(Failure::new("bitcoin source transaction mismatch"));
                }
                Ok(serialize_hex(&tx).into())
            }
            "blockHash" => Ok(self
                .block_hash(decode(args[0].clone())?)
                .await?
                .to_string()
                .into()),
            "json" => {
                let limit = decode(args[1].clone())?;
                let path = text(&args[0])?.to_owned();
                let Reply::Ord(body) = self.io.call(Effect::Ord { path, limit }).await? else {
                    return Err(invalid());
                };
                let Some(body) = body else {
                    return Ok(Value::Null);
                };
                if body.len() > limit {
                    return Err(Failure::new("bitcoin ordinal observation too large"));
                }
                serde_json::from_slice(&body)
                    .map_err(|_| Failure::new("invalid bitcoin ordinal observation"))
            }
            _ => Err(invalid()),
        }
    }
}
