//! Exercise the suspended host against the same synthetic provider and store
//! as the synchronous wallet. No HTTP client or network is involved.
use super::{
    funding,
    offline::{Memory, Offline},
};
use bitcoin::{blockdata::constants::genesis_block, consensus::encode::serialize_hex, Network};
use glyphteck_bitcoin::{
    bitcoin_data::decode_hex,
    effects::Step,
    wallet::{
        esplora::{connect, Request, Response},
        Chain, Failure, Result, Session, State, Status, Storage, Task,
    },
    DEFAULT_APPLICATION,
};
use serde_json::json;

struct Provider {
    store: Memory,
    chain: Offline,
    network: Network,
    selectors: Vec<Network>,
    malformed: bool,
    corrupt_value: bool,
}

fn session() -> Result<Session> {
    Session::open(
        &[7; 32],
        DEFAULT_APPLICATION,
        "local-test",
        Network::Regtest,
    )
}

fn invalid() -> Failure {
    Failure::new("unexpected provider observation")
}

fn http(bytes: impl Into<Vec<u8>>) -> Response {
    Response::Http {
        status: 200,
        bytes: bytes.into(),
    }
}

fn missing() -> Response {
    Response::Http {
        status: 404,
        bytes: vec![],
    }
}

impl Provider {
    fn new() -> Self {
        Self {
            store: Memory::default(),
            chain: Offline::default(),
            network: Network::Regtest,
            selectors: Vec::new(),
            malformed: false,
            corrupt_value: false,
        }
    }

    fn get(&mut self, path: &str) -> Result<Response> {
        let fields = path.split('/').collect::<Vec<_>>();
        Ok(match fields.as_slice() {
            ["", "block-height", "0"] => http(genesis_block(self.network).block_hash().to_string()),
            ["", "block-height", height] => http(
                self.chain
                    .block_hash(height.parse().map_err(|_| invalid())?)?
                    .to_string(),
            ),
            ["", "blocks", "tip", "hash"] => http(self.chain.checkpoint()?.block_hash.to_string()),
            ["", "block", id] => {
                let tip = self.chain.checkpoint()?;
                let height = if *id == tip.block_hash.to_string() {
                    tip.height
                } else {
                    assert_eq!(*id, self.chain.block_hash(1)?.to_string());
                    1
                };
                http(json!({"id":id,"height":height}).to_string())
            }
            ["", "address", address] => {
                let usage = self.chain.activity(address)?;
                if self.malformed {
                    http(
                        json!({"address":address,"chain_stats":[0],
                        "mempool_stats":{"tx_count":0}})
                        .to_string(),
                    )
                } else {
                    http(
                        json!({"address":address,
                        "chain_stats":{"tx_count":usage.confirmed},
                        "mempool_stats":{"tx_count":usage.pending}})
                        .to_string(),
                    )
                }
            }
            ["", "address", address, "utxo"] => {
                let rows = self
                    .chain
                    .unspent(address)?
                    .into_iter()
                    .map(|coin| {
                        json!({
                            "txid":coin.outpoint.txid.to_string(), "vout":coin.outpoint.vout,
                            "value":coin.value_sats + u64::from(self.corrupt_value),
                            "status":{"confirmed":true,"block_height":1}
                        })
                    })
                    .collect::<Vec<_>>();
                http(json!(rows).to_string())
            }
            ["", "tx", id, "hex"] => {
                let id = id.parse().map_err(|_| invalid())?;
                http(serialize_hex(&self.chain.transaction(id)?))
            }
            ["", "tx", id, "outspends"] => {
                let id = id.parse().map_err(|_| invalid())?;
                let tx = self.chain.transaction(id)?;
                let rows = tx
                    .output
                    .iter()
                    .map(|_| json!({"spent":false}))
                    .collect::<Vec<_>>();
                http(json!(rows).to_string())
            }
            ["", "tx", id] => {
                let txid = id.parse().map_err(|_| invalid())?;
                let status = match self.chain.status(txid)? {
                    None => return Ok(missing()),
                    Some(Status::Pending) => json!({"confirmed":false}),
                    Some(Status::Confirmed(at)) => json!({
                        "confirmed":true,"block_height":at.height,"block_hash":at.block_hash.to_string()
                    }),
                };
                let tx = self.chain.transaction(txid)?;
                let rows = tx
                    .output
                    .iter()
                    .map(|o| {
                        json!({
                            "value":o.value.to_sat(),"scriptpubkey":o.script_pubkey.to_hex_string()
                        })
                    })
                    .collect::<Vec<_>>();
                http(
                    json!({"txid":id,"status":status,"vin":[{"is_coinbase":tx.is_coinbase()}],
                    "vout":rows})
                    .to_string(),
                )
            }
            _ => return Err(invalid()),
        })
    }

    fn handle(&mut self, request: Request) -> Result<Response> {
        Ok(match request {
            Request::Select(network) => {
                self.network = network;
                self.selectors.push(network);
                Response::Selected
            }
            Request::Read(reference) => Response::Read(self.store.read(&reference)?),
            Request::Write {
                reference,
                expected,
                ciphertext,
            } => Response::Write(
                self.store
                    .write(&reference, expected.as_deref(), ciphertext)?,
            ),
            Request::Get { path, limit } => {
                let response = self.get(&path)?;
                if let Response::Http { bytes, .. } = &response {
                    assert!(bytes.len() <= limit);
                }
                response
            }
            Request::Ord { path, limit } => {
                self.chain.ord(&path, limit)?.map_or_else(missing, http)
            }
            Request::Broadcast { body } => {
                let raw = decode_hex(&body).map_err(Failure::new)?;
                http(self.chain.broadcast(&raw)?.to_string())
            }
        })
    }

    fn execute<T: 'static>(&mut self, task: Task<T>) -> Result<T> {
        self.execute_with(task, |_| None)
    }

    fn execute_with<T: 'static>(
        &mut self,
        task: Task<T>,
        mut intercept: impl FnMut(&Request) -> Option<Response>,
    ) -> Result<T> {
        let mut operation = connect(task);
        let mut answer = None;
        self.network = Network::Regtest;
        loop {
            match operation.step(answer.take()).map_err(|_| invalid())? {
                Step::Done(result) => return result,
                Step::Request(request) => {
                    answer = Some(match intercept(&request) {
                        Some(response) => Ok(response),
                        None => self.handle(request),
                    });
                }
            }
        }
    }
}

#[test]
fn discovery_binds_multiple_outputs_to_their_amount_and_address_in_one_read() -> Result<()> {
    let mut port = Provider::new();
    let account = session()?;
    let id = port.execute(account.create("savings"))?.id;
    let receive = port.execute(account.address(&id))?;
    let other = port.execute(account.address(&id))?;
    port.chain.fund(&receive, 10_000);
    let point = port.chain.unspent(&receive.address)?[0].outpoint;
    let mut tx = port.chain.transaction(point.txid)?;
    let mut extra = tx.output[0].clone();
    extra.value = bitcoin::Amount::from_sat(20_000);
    tx.output.push(extra.clone());
    extra.script_pubkey = bitcoin::ScriptBuf::from_hex(&other.script).unwrap();
    tx.output.push(extra);
    let txid = tx.compute_txid().to_string();
    let hex = serialize_hex(&tx);
    let unspent = format!("/address/{}/utxo", receive.address);
    let source = format!("/tx/{txid}/hex");
    let inventory_rule = |vout: u32, value: u64| {
        glyphteck_bitcoin::bitcoin_inventory_rule(
            "fundingOutputs",
            json!({
                "txid": txid, "hex": hex, "script": receive.script,
                "outputs": [{"vout":0,"value":10_000},{"vout":vout,"value":value}]
            }),
        )
    };
    let row = |vout: u32, value: u64| {
        json!({"txid":txid,"vout":vout,"value":value,"status":{"confirmed":true,"block_height":1}})
    };
    let mut inspect = |vout, value| {
        let rows = json!([row(0, 10_000), row(vout, value)]);
        let mut reads = 0;
        let result = port.execute_with(account.inventory(&id), |request| match request {
            Request::Get { path, .. } if path == &unspent => Some(http(rows.to_string())),
            Request::Get { path, .. } if path == &source => {
                reads += 1;
                Some(http(hex.clone()))
            }
            // Only measure discovery. Ordinal classification separately
            // obtains its own fresh transaction and chain observations.
            Request::Ord { .. } => Some(missing()),
            _ => None,
        });
        assert_eq!(reads, 1);
        result
    };
    assert_eq!(inventory_rule(1, 20_000)?, json!(true));
    let inventory = inspect(1, 20_000)?;
    assert_eq!(inventory.utxos.len(), 2);
    assert_eq!(inventory.balance.owned_sats, 30_000);
    assert_eq!(inventory.balance.unknown_sats, 30_000);
    assert_eq!(inventory.balance.available_sats, 0);
    for (index, amount) in [(1, 19_999), (2, 20_000), (3, 20_000)] {
        let failure = inspect(index, amount).err().unwrap();
        assert_eq!(failure.message(), "bitcoin funding output mismatch");
        let rejected = inventory_rule(index, amount).unwrap_err();
        assert_eq!(rejected.message(), failure.message());
    }
    Ok(())
}

#[test]
fn incomplete_http_replies_cannot_empty_a_wallet_or_certify_ordinary_sats() -> Result<()> {
    let mut port = Provider::new();
    let account = session()?;
    let id = port.execute(account.create("savings"))?.id;
    let receive = port.execute(account.address(&id))?;
    port.chain.fund(&receive, 100_000);
    for status in [202, 203, 206] {
        let discovery = port.execute_with(account.inventory(&id), |request| match request {
            Request::Get { path, .. } if path.ends_with("/utxo") => Some(Response::Http {
                status,
                bytes: b"[]".to_vec(),
            }),
            _ => None,
        });
        assert_eq!(discovery.err().unwrap().code(), Some("bitcoin/provider"));
        let uncertain = port.execute_with(account.inventory(&id), |request| match request {
            Request::Ord { path, .. } if path.starts_with("/r/utxo/") => Some(Response::Http {
                status,
                bytes: br#"{"value":100000,"inscriptions":[]}"#.to_vec(),
            }),
            _ => None,
        })?;
        assert_eq!(uncertain.balance.owned_sats, 100_000);
        assert_eq!(uncertain.balance.unknown_sats, 100_000);
        assert_eq!(uncertain.balance.available_sats, 0);
        assert!(!uncertain.utxos[0].spendable_as_bitcoin);
    }
    let complete = port.execute(account.inventory(&id))?;
    assert_eq!(complete.balance.available_sats, 100_000);
    assert_eq!(complete.balance.unknown_sats, 0);
    assert!(port.chain.attempts.is_empty());
    Ok(())
}

#[test]
fn payment_list_reopens_only_the_selected_wallet_payments() -> Result<()> {
    let mut port = Provider::new();
    let account = session()?;
    let id = port.execute(account.savings_wallet(true))?.unwrap().id;
    let other = port.execute(account.create("other"))?.id;
    let source = port.execute(account.address(&id))?;
    let destination = port.execute(account.address(&id))?.address;
    port.chain.fund(&source, 100_000);
    let inventory = port.execute(account.inventory(&id))?;
    let coin = &inventory.utxos[0].point;
    let publication = port.execute(account.prepare_publication(
        &id,
        funding(coin),
        &destination,
        b"disconnected bitcoin",
        "text/plain",
        330,
    )?)?;
    let publication_id = &publication.terms().operation_id;
    port.execute(account.cancel(publication_id, None))?;
    let payment = port.execute(account.prepare_payment(
        &id,
        [0x32; 16],
        funding(coin),
        &destination,
        10_000,
    ))?;

    let reopened = session()?;
    let all = port.execute(reopened.operations(None))?;
    assert_eq!(all.len(), 2);
    assert!(all.iter().any(|op| &op.operation_id == publication_id));
    let selected = port.execute(reopened.operations(Some(&id)))?;
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].operation_id, payment.terms().operation_id);
    assert!(port.execute(reopened.operations(Some(&other)))?.is_empty());
    for empty in ["", " "] {
        let failure = port
            .execute_with(reopened.operations(Some(empty)), |_| panic!("unexpected I/O"))
            .err()
            .unwrap();
        assert_eq!(failure.code(), Some("bitcoin/wallet"));
    }
    assert!(port.chain.attempts.is_empty());
    Ok(())
}

#[test]
fn suspended_wallet_spends_only_the_selected_ordinary_inputs_and_reconciles_loss() -> Result<()> {
    let mut port = Provider::new();
    let account = session()?;
    let other = port.execute(account.create("savings"))?.id;
    assert!(port.execute(account.savings_wallet(false))?.is_none());
    let id = port.execute(account.savings_wallet(true))?.unwrap().id;
    assert_ne!(id, other);
    let source = port.execute(account.address(&id))?;
    let destination = port.execute(account.address(&id))?.address;
    port.chain.fund(&source, 100_000);
    port.malformed = true;
    assert!(port.execute(account.inventory(&id)).is_err());
    port.malformed = false;
    port.corrupt_value = true;
    assert!(port.execute(account.inventory(&id)).is_err());
    port.corrupt_value = false;
    port.chain.unindexed = true;
    let unknown = port.execute(account.inventory(&id))?;
    assert_eq!(unknown.balance.unknown_sats, 100_000);
    assert_eq!(unknown.balance.available_sats, 0);
    assert!(!unknown.utxos[0].spendable_as_bitcoin);
    port.chain.unindexed = false;
    let inventory = port.execute(account.inventory(&id))?;
    assert_eq!(inventory.balance.available_sats, 100_000);
    assert_eq!(inventory.utxos.len(), 1);
    let selected = funding(&inventory.utxos[0].point);
    let review =
        port.execute(account.prepare_payment(&id, [0x31; 16], selected, &destination, 10_000))?;
    let order = &review.terms().operation_id;
    assert_eq!(order, &"31".repeat(16));
    assert!(port
        .execute(account.operation(order, Some(&other)))
        .is_err());
    assert!(port.execute(account.cancel(order, Some(&other))).is_err());
    assert!(port.execute(account.send(&review, Some(&other))?).is_err());
    assert!(port.chain.attempts.is_empty());
    port.chain.lose_reply = true;
    let accepted = port.execute(account.send(&review, Some(&id))?)?;
    assert_eq!(accepted.state, State::Pending);
    assert_eq!(port.chain.attempts.len(), 1);
    let reopened = session()?;
    assert_eq!(
        port.execute(reopened.savings_wallet(false))?.unwrap().id,
        id
    );
    assert_eq!(port.execute(reopened.operations(Some(&id)))?.len(), 1);
    assert!(port.execute(reopened.resume(order, Some(&other))).is_err());
    port.chain.confirmed = true;
    let final_row = port.execute(reopened.resume(order, Some(&id)))?;
    assert_eq!(final_row.state, State::Confirmed);
    assert_eq!(
        final_row.receipt.unwrap().txid,
        accepted.receipt.unwrap().txid
    );
    assert_eq!(port.chain.attempts.len(), 1);
    Ok(())
}

#[test]
fn deletion_checks_each_genesis_and_preserves_the_session_network() -> Result<()> {
    let mut port = Provider::new();
    let account = session()?;
    let id = port.execute(account.create("savings"))?.id;
    for (reported, rejected) in [
        (Network::Regtest, Network::Bitcoin),
        (Network::Bitcoin, Network::Regtest),
    ] {
        port.selectors.clear();
        let review = port.execute_with(account.inspect_for_deletion(), |request| match request {
            Request::Get { path, .. } if path == "/block-height/0" => {
                Some(http(genesis_block(reported).block_hash().to_string()))
            }
            _ => None,
        });
        let failure = review.err().unwrap();
        assert_eq!(failure.message(), "bitcoin provider chain identity mismatch");
        assert_eq!(port.selectors.last(), Some(&rejected));
    }
    assert!(!port.execute(account.inspect_for_deletion())?.has_funds);
    port.selectors.clear();
    let receive = port.execute(account.address(&id))?;
    assert!(receive.address.starts_with("bcrt1"));
    assert!(port.selectors.is_empty());
    assert!(port.chain.attempts.is_empty());
    Ok(())
}

#[test]
fn full_account_retirement_rechecks_both_networks_and_releases_a_failed_inspection() -> Result<()> {
    let mut port = Provider::new();
    let account = session()?;
    let ordinary = port.execute(account.create("other"))?.id;
    let savings = port.execute(account.savings_wallet(true))?.unwrap().id;
    let before = port.execute(account.inspect_for_deletion())?;
    assert!(!before.has_funds);
    assert!(port.selectors.contains(&Network::Bitcoin));
    assert!(port.selectors.contains(&Network::Regtest));
    port.selectors.clear();
    port.malformed = true;
    assert!(port.execute(account.retire(before)).is_err());
    port.malformed = false;
    assert_eq!(port.execute(account.wallets())?.len(), 2);
    let source = port.execute(account.address(&ordinary))?;
    port.chain.fund(&source, 100_000);
    let reviewed = port.execute(account.inspect_for_deletion())?;
    assert!(reviewed.has_funds);
    assert!(port.execute(account.retire(reviewed)).is_err());
    assert_eq!(
        port.execute(account.savings_wallet(false))?.unwrap().id,
        savings
    );
    assert!(port.chain.attempts.is_empty());
    Ok(())
}
