//! Synthetic chain and in-memory ciphertext store for the native example.
//! There is no network client here. None of these observations are usable
//! on a real chain. A real host must persist records across process exits.

use bitcoin::{
    absolute::LockTime, blockdata::constants::genesis_block, consensus::deserialize, hashes::Hash,
    transaction::Version, Amount, BlockHash, Network, OutPoint, ScriptBuf, Transaction, TxIn,
    TxOut, Txid,
};
use glyphteck_bitcoin::wallet::{
    Activity, Chain, Checkpoint, Coin, Failure, Output, ReceiveAddress, Record, Reference, Result,
    Spend, Status, Storage, Write,
};
use serde_json::json;
use std::collections::BTreeMap;

#[derive(Default)]
pub struct Memory {
    records: BTreeMap<String, (String, Vec<u8>)>,
    revision: u64,
}

impl Storage for Memory {
    fn read(&mut self, reference: &Reference) -> Result<Option<Record>> {
        Ok(self
            .records
            .get(reference.id())
            .map(|(version, data)| Record::new(version.clone(), data.clone())))
    }

    fn write(
        &mut self,
        reference: &Reference,
        expected: Option<&str>,
        ciphertext: Vec<u8>,
    ) -> Result<Write> {
        let id = reference.id();
        if self.records.get(id).map(|(version, _)| version.as_str()) != expected {
            return Ok(Write::Conflict);
        }
        self.revision += 1;
        self.records
            .insert(id.to_owned(), (self.revision.to_string(), ciphertext));
        Ok(Write::Applied)
    }
}

#[derive(Default)]
pub struct Offline {
    source: Option<(String, Transaction)>,
    seen: BTreeMap<Txid, Transaction>,
    pub attempts: Vec<Vec<u8>>,
    pub lose_reply: bool,
    pub interrupted: bool,
    pub unindexed: bool,
    pub confirmed: bool,
    pub stale_confirmation: bool,
    pub alternate_anchor: bool,
}

fn missing() -> Failure {
    Failure::new("no such fixture transaction")
}

impl Offline {
    /// One synthetic mature coinbase with no inscriptions.
    pub fn fund(&mut self, receive: &ReceiveAddress, sats: u64) {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                script_sig: ScriptBuf::from_bytes(vec![1, 1]),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: ScriptBuf::from_hex(&receive.script).unwrap(),
            }],
        };
        self.source = Some((receive.address.clone(), tx));
    }

    fn source(&self) -> Result<&Transaction> {
        self.source.as_ref().map(|(_, tx)| tx).ok_or_else(missing)
    }

    fn spender(&self, point: OutPoint) -> Option<Txid> {
        self.seen.iter().find_map(|(id, tx)| {
            tx.input
                .iter()
                .any(|i| i.previous_output == point)
                .then_some(*id)
        })
    }
}

impl Chain for Offline {
    fn block_hash(&mut self, height: u32) -> Result<BlockHash> {
        Ok(match height {
            0 => genesis_block(Network::Regtest).block_hash(),
            1 if self.alternate_anchor => BlockHash::hash(b"alternate fixture"),
            _ => BlockHash::hash(&height.to_le_bytes()),
        })
    }

    fn checkpoint(&mut self) -> Result<Checkpoint> {
        let height = if self.confirmed { 101 } else { 100 };
        Ok(Checkpoint {
            height,
            block_hash: self.block_hash(height)?,
        })
    }

    fn activity(&mut self, address: &str) -> Result<Activity> {
        let used = self
            .source
            .as_ref()
            .is_some_and(|(receiver, _)| receiver == address);
        Ok(Activity {
            confirmed: u64::from(used),
            pending: 0,
        })
    }

    fn unspent(&mut self, address: &str) -> Result<Vec<Coin>> {
        let Some((receiver, tx)) = &self.source else {
            return Ok(vec![]);
        };
        let outpoint = OutPoint::new(tx.compute_txid(), 0);
        if receiver != address || self.spender(outpoint).is_some() {
            return Ok(vec![]);
        }
        Ok(vec![Coin {
            outpoint,
            value_sats: tx.output[0].value.to_sat(),
            coinbase: true,
            confirmations: 100,
        }])
    }

    fn output(&mut self, point: OutPoint) -> Result<Output> {
        let tx = self.transaction(point.txid)?;
        let coinbase = tx.is_coinbase();
        Ok(Output {
            output: tx
                .output
                .get(point.vout as usize)
                .ok_or_else(missing)?
                .clone(),
            coinbase,
            confirmations: if coinbase {
                100
            } else {
                u32::from(self.confirmed)
            },
            spend: self
                .spender(point)
                .map_or(Spend::Unspent, |id| Spend::Spent(Some(id))),
        })
    }

    fn transaction(&mut self, id: Txid) -> Result<Transaction> {
        if self.source()?.compute_txid() == id {
            return Ok(self.source()?.clone());
        }
        self.seen.get(&id).cloned().ok_or_else(missing)
    }

    fn status(&mut self, id: Txid) -> Result<Option<Status>> {
        Ok(if self.source()?.compute_txid() == id {
            Some(Status::Confirmed(Checkpoint {
                height: 1,
                block_hash: self.block_hash(1)?,
            }))
        } else if !self.seen.contains_key(&id) {
            None
        } else if self.confirmed {
            let mut placement = self.checkpoint()?;
            if self.stale_confirmation {
                placement.block_hash = BlockHash::hash(b"orphaned block");
            }
            Some(Status::Confirmed(placement))
        } else {
            Some(Status::Pending)
        })
    }

    fn ord(&mut self, path: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        if self.unindexed {
            return Ok(None);
        }
        let checkpoint = self.checkpoint()?;
        let value = if path == "/r/blockheight" {
            json!(checkpoint.height)
        } else if path == format!("/r/blockhash/{}", checkpoint.height) {
            json!(checkpoint.block_hash.to_string())
        } else if path == format!("/r/utxo/{}:0", self.source()?.compute_txid()) {
            json!({"value": self.source()?.output[0].value.to_sat(), "inscriptions":[]})
        } else {
            return Ok(None);
        };
        let bytes = value.to_string().into_bytes();
        assert!(bytes.len() <= limit);
        Ok(Some(bytes))
    }

    fn broadcast(&mut self, signed: &[u8]) -> Result<Txid> {
        let tx: Transaction = deserialize(signed).map_err(|_| missing())?;
        self.attempts.push(signed.to_vec());
        if self.interrupted {
            return Err(Failure::new("fixture relay unavailable"));
        }
        let id = tx.compute_txid();
        self.seen.insert(id, tx);
        if self.lose_reply {
            return Err(Failure::new("fixture relay lost reply"));
        }
        Ok(id)
    }
}
