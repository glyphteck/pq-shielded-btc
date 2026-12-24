//! disconnected bitcoin core harness for fresh, disposable regtest chains.
pub mod relay;
pub mod round;
use anyhow::{Context, Result, bail, ensure};
use base64ct::{Base64, Encoding};
use bitcoin::{
    Address, Amount, Block, Denomination, OutPoint, Transaction, TxIn, TxOut,
    absolute::LockTime,
    consensus::{deserialize, encode::serialize_hex},
    opcodes::all::OP_RETURN,
    script::Instruction,
    transaction::Version,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::value::RawValue;
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;
use zeroize::Zeroizing;

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Coin {
    pub point: OutPoint,
    pub output: TxOut,
}

impl Coin {
    pub fn at(tx: &Transaction, index: usize) -> Result<Self> {
        Ok(Self {
            point: OutPoint::new(tx.compute_txid(), u32::try_from(index)?),
            output: tx.output.get(index).context("missing output")?.clone(),
        })
    }

    pub fn sats(&self) -> u64 {
        self.output.value.to_sat()
    }
}

/// A confirmed data output. The payload contains exactly the pushed bytes,
/// including any application prefix, without the opcode or push length.
#[derive(Debug, PartialEq, Eq)]
pub struct Publication {
    pub height: u32,
    pub output: OutPoint,
    pub payload: Vec<u8>,
}

impl Publication {
    /// Both demonstrations put their data in the final transaction output.
    pub fn from_last_output(height: u32, tx: &Transaction) -> Result<Self> {
        let payload = read_data(tx)?.to_vec();
        let vout = u32::try_from(tx.output.len() - 1)?;
        Ok(Self {
            height,
            output: OutPoint::new(tx.compute_txid(), vout),
            payload,
        })
    }
}

/// Read one minimally encoded push after OP_RETURN in a zero-value last output.
pub fn read_data(tx: &Transaction) -> Result<&[u8]> {
    let output = tx.output.last().context("missing data carrier")?;
    let mut it = output.script_pubkey.instructions_minimal();
    ensure!(
        matches!(it.next().transpose()?, Some(Instruction::Op(OP_RETURN))),
        "missing OP_RETURN"
    );
    let Some(Instruction::PushBytes(push)) = it.next().transpose()? else {
        bail!("missing data push")
    };
    ensure!(
        it.next().is_none() && output.value == Amount::ZERO,
        "bad carrier"
    );
    Ok(push.as_bytes())
}

pub fn spending(point: OutPoint, output: Vec<TxOut>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: point,
            ..TxIn::default()
        }],
        output,
    }
}

/// The stock and research runners select their node at compile time.
/// Neither accepts a user-supplied network, data directory or RPC endpoint.
#[derive(Clone, Copy)]
pub enum Engine {
    Stock,
    Proof,
}

impl Engine {
    fn program(self) -> &'static str {
        match self {
            Self::Stock => "bitcoind",
            Self::Proof => "glyphteck-proof-regtestd",
        }
    }

    fn identity(self) -> &'static str {
        match self {
            Self::Stock => "/Satoshi:",
            Self::Proof => "/GlyphteckProof:",
        }
    }
}

const EMPTY: [(); 0] = [];
const RPC_VERSION: &str = "2.0";
const REQUEST_ID: &str = "suite";

#[derive(Serialize)]
struct Request<'a, T> {
    jsonrpc: &'static str,
    id: &'static str,
    method: &'a str,
    params: T,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
struct Response<T> {
    jsonrpc: String,
    id: String,
    #[serde(default, deserialize_with = "present")]
    result: Option<T>,
    #[serde(default, deserialize_with = "present")]
    error: Option<RpcError>,
}

// Core returns an explicit null for a successful submitblock. A missing
// result on a JSON-RPC error must stay distinct even when T is Option<_>.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    value: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(value).map(Some)
}

#[derive(Deserialize)]
struct RpcError {
    code: i32,
    message: String,
}

fn rpc_result<T: DeserializeOwned>(method: &str, body: &str) -> Result<T> {
    let reply: Response<T> =
        serde_json::from_str(body).with_context(|| format!("invalid bitcoind {method} reply"))?;
    ensure!(
        reply.jsonrpc == RPC_VERSION && reply.id == REQUEST_ID,
        "wrong RPC response"
    );
    match (reply.result, reply.error) {
        (Some(value), None) => Ok(value),
        (None, Some(error)) => bail!("bitcoind {method} ({}): {}", error.code, error.message),
        _ => bail!("expected exactly one result or error for {method}"),
    }
}

#[derive(Deserialize)]
struct Network {
    networkactive: bool,
    connections: u64,
    subversion: String,
}
#[derive(Deserialize)]
struct Blockchain {
    chain: String,
}
#[derive(Deserialize)]
struct DeploymentInfo {
    deployments: ResearchRules,
}
#[derive(Deserialize)]
struct ResearchRules {
    hashstone: Deployment,
}
#[derive(Deserialize)]
struct Deployment {
    active: bool,
    height: u32,
}
#[derive(Deserialize)]
struct Acceptance {
    txid: String,
    wtxid: String,
    allowed: Option<bool>,
    vsize: Option<usize>,
    fees: Option<Fees>,
    #[serde(rename = "reject-reason")]
    reason: Option<String>,
}
#[derive(Deserialize)]
struct Fees {
    base: Box<RawValue>,
}
#[derive(Deserialize)]
struct Confirmed {
    confirmations: u32,
    value: Box<RawValue>,
    #[serde(rename = "scriptPubKey")]
    script: PublicScript,
}
#[derive(Deserialize)]
struct PublicScript {
    hex: String,
}

// Keep the exact decimal RPC token. Never round-trip bitcoin through f64.
fn sats(value: &RawValue) -> Result<u64> {
    Ok(Amount::from_str_in(value.get(), Denomination::Bitcoin)?.to_sat())
}

pub struct RegtestNode {
    _dir: TempDir,
    child: Child,
    port: u16,
    cookie_path: PathBuf,
}

impl RegtestNode {
    pub fn start(engine: Engine) -> Result<Self> {
        let dir = TempDir::new()?;
        let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        let child = Command::new(engine.program())
            .args([
                "-regtest",
                "-server=1",
                "-listen=0",
                "-networkactive=0",
                "-dnsseed=0",
                "-discover=0",
                "-dbcache=32",
                "-par=1",
                "-acceptnonstdtxn=0",
                "-txindex=0",
                &format!("-datadir={}", dir.path().display()),
                &format!("-rpcport={port}"),
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("start {} from PATH", engine.program()))?;
        let cookie_path = dir.path().join("regtest/.cookie");
        let mut node = Self {
            _dir: dir,
            child,
            port,
            cookie_path,
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = node.child.try_wait()? {
                bail!("bitcoind stopped during startup ({status})");
            }
            if node.cookie_path.exists() && node.height().is_ok() {
                break;
            }
            ensure!(Instant::now() < deadline, "timed out waiting for bitcoind");
            thread::sleep(Duration::from_millis(50));
        }
        let info: Network = node.rpc("getnetworkinfo", EMPTY)?;
        let blockchain: Blockchain = node.rpc("getblockchaininfo", EMPTY)?;
        ensure!(
            blockchain.chain == "regtest"
                && !info.networkactive
                && info.connections == 0
                && node.height()? == 0,
            "expected isolated regtest"
        );
        ensure!(
            info.subversion.starts_with(engine.identity()),
            "unexpected node for {}",
            engine.program()
        );
        if let Engine::Proof = engine {
            let rules: DeploymentInfo = node.rpc("getdeploymentinfo", EMPTY)?;
            let hashstone = rules.deployments.hashstone;
            ensure!(
                hashstone.active && hashstone.height == 1,
                "expected Hashstone from block one"
            );
            eprintln!("Hashstone active from height 1");
        }
        eprintln!("regtest node {}", info.subversion);
        Ok(node)
    }

    fn rpc<T: DeserializeOwned>(&self, method: &str, params: impl Serialize) -> Result<T> {
        let cookie = Zeroizing::new(fs::read_to_string(&self.cookie_path)?);
        let auth = Zeroizing::new(Base64::encode_string(cookie.trim().as_bytes()));
        let body = serde_json::to_string(&Request {
            jsonrpc: RPC_VERSION,
            id: REQUEST_ID,
            method,
            params,
        })?;
        let mut stream = TcpStream::connect(("127.0.0.1", self.port))?;
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        stream.set_write_timeout(Some(Duration::from_secs(60)))?;
        let req = Zeroizing::new(format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.port,
            auth.as_str(),
            body.len()
        ));
        stream.write_all(req.as_bytes())?;
        let mut resp = String::new();
        stream.read_to_string(&mut resp)?;
        let (_, json_body) = resp.split_once("\r\n\r\n").context("malformed HTTP")?;
        rpc_result(method, json_body)
    }

    pub fn height(&self) -> Result<u32> {
        self.rpc("getblockcount", EMPTY)
    }

    pub fn mine(&self, n: u32, addr: &Address) -> Result<()> {
        self.rpc::<Vec<String>>("generatetoaddress", (n, addr.to_string()))?;
        Ok(())
    }

    /// Do not recycle one-time keys into the miner's subsequent coinbases.
    pub fn mine_empty(&self, n: u32) -> Result<()> {
        self.rpc::<Vec<String>>("generatetodescriptor", (n, "raw(6a)"))?;
        Ok(())
    }

    pub fn block(&self, height: u32) -> Result<Block> {
        let hash: String = self.rpc("getblockhash", [height])?;
        let raw: String = self.rpc("getblock", (hash, 0))?;
        Ok(deserialize(&hex::decode(raw)?)?)
    }

    pub fn blocks(&self, through: u32) -> Result<Vec<String>> {
        ensure!(self.height()? == through, "unexpected chain height");
        (1..=through)
            .map(|height| Ok(serialize_hex(&self.block(height)?)))
            .collect()
    }

    /// Coinbases must retain the same outpoints across process restarts. Before
    /// anyone signs, save the complete funding prefix bound to these addresses.
    pub fn matured(
        engine: Engine,
        store: &glyphteck_delivery::recovery::Store,
        addresses: &[Address],
    ) -> Result<Self> {
        let maturity = bitcoin::blockdata::constants::COINBASE_MATURITY;
        let ordered = addresses.iter().map(Address::to_string).collect::<Vec<_>>();
        let identity = glyphteck_delivery::local::encode(&(engine.identity(), &ordered, maturity))?;
        let blocks = store.remember("funding", &identity, || {
            let node = Self::start(engine)?;
            for addr in addresses {
                node.mine(1, addr)?;
            }
            node.mine_empty(maturity)?;
            let blocks = node.blocks(u32::try_from(addresses.len())? + maturity)?;
            node.stop()?;
            Ok(blocks)
        })?;
        let node = Self::import(engine, &blocks)?;
        for (i, address) in addresses.iter().enumerate() {
            let block = node.block(u32::try_from(i + 1)?)?;
            ensure!(
                block.txdata[0].output[0].script_pubkey == address.script_pubkey(),
                "funding key mismatch"
            );
        }
        Ok(node)
    }

    pub fn import(engine: Engine, blocks: &[String]) -> Result<Self> {
        let node = Self::start(engine)?;
        for (i, raw) in blocks.iter().enumerate() {
            node.submit_block(raw)
                .with_context(|| format!("block {}", i + 1))?;
        }
        ensure!(node.height()? as usize == blocks.len(), "incomplete chain");
        Ok(node)
    }

    pub fn submit_block(&self, raw_hex: &str) -> Result<()> {
        let rejection: Option<String> = self.rpc("submitblock", [raw_hex])?;
        ensure!(rejection.is_none(), "submitblock rejected: {rejection:?}");
        Ok(())
    }

    fn acceptance(&self, tx: &Transaction) -> Result<Acceptance> {
        let [test]: [Acceptance; 1] = self.rpc("testmempoolaccept", [[serialize_hex(tx)]])?;
        ensure!(
            test.txid == tx.compute_txid().to_string()
                && test.wtxid == tx.compute_wtxid().to_string(),
            "mempool response for a different transaction"
        );
        Ok(test)
    }

    /// Observe policy on an existing transaction without sending it to the mempool.
    pub fn policy_rejection(&self, tx: &Transaction) -> Result<Option<String>> {
        let test = self.acceptance(tx)?;
        match test.allowed {
            Some(true) => Ok(None),
            Some(false) => Ok(Some(test.reason.context("missing rejection reason")?)),
            None => bail!("no mempool decision"),
        }
    }

    fn check_spend(&self, tx: &Transaction, expected_fee: u64) -> Result<()> {
        let test = self.acceptance(tx)?;
        ensure!(
            test.allowed == Some(true),
            "regtest mempool rejection: {:?}",
            test.reason
        );
        ensure!(
            test.vsize == Some(tx.vsize())
                && sats(&test.fees.context("missing mempool fees")?.base)? == expected_fee,
            "core disagrees with the signed payment"
        );
        Ok(())
    }

    pub fn unspent(&self, coin: &Coin) -> Result<bool> {
        let found: Option<Confirmed> = self.rpc(
            "gettxout",
            (coin.point.txid.to_string(), coin.point.vout, false),
        )?;
        let Some(out) = found else { return Ok(false) };
        ensure!(
            out.confirmations > 0
                && sats(&out.value)? == coin.sats()
                && hex::decode(out.script.hex)? == coin.output.script_pubkey.as_bytes(),
            "core disagrees with the confirmed output"
        );
        Ok(true)
    }

    pub fn broadcast_and_mine(
        &self,
        tx: &Transaction,
        expected_height: u32,
        expected_fee: u64,
    ) -> Result<()> {
        self.check_spend(tx, expected_fee)?;
        let txid: String = self.rpc("sendrawtransaction", [serialize_hex(tx)])?;
        ensure!(
            txid == tx.compute_txid().to_string(),
            "unexpected transaction id"
        );
        self.mine_empty(1)?;
        let mined = self.block(expected_height)?;
        ensure!(mined.txdata.get(1) == Some(tx), "mined tx mismatch");
        Ok(())
    }

    /// Inspect the confirmed chain without the specified block and its descendants.
    /// Restore those exact blocks before any participant makes a new payment.
    pub fn check_rollback(
        &self,
        first_height: u32,
        inspect: impl FnOnce(&Self) -> Result<()>,
    ) -> Result<()> {
        let last = self.height()?;
        ensure!((1..=last).contains(&first_height), "invalid rollback range");
        let tip = self.block(last)?.block_hash();
        let first = self.block(first_height)?.block_hash().to_string();
        self.rpc::<()>("invalidateblock", [&first])?;
        ensure!(
            self.height()? == first_height - 1,
            "unexpected rollback height"
        );
        inspect(self)?;
        self.rpc::<()>("reconsiderblock", [&first])?;
        ensure!(
            self.height()? == last && self.block(last)?.block_hash() == tip,
            "branch did not return"
        );
        println!(
            "{}-block rollback restored tip {tip}",
            last - first_height + 1
        );
        Ok(())
    }

    pub fn stop(mut self) -> Result<()> {
        self.rpc::<String>("stop", EMPTY)?;
        ensure!(self.child.wait()?.success(), "bitcoind exited abnormally");
        Ok(())
    }
}

impl Drop for RegtestNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::ScriptBuf;

    #[test]
    fn nullable_rpc_results_require_an_explicit_result() -> Result<()> {
        let submit = |body: &str| rpc_result::<Option<String>>("submitblock", body);
        let success = r#"{"jsonrpc":"2.0","id":"suite","result":null}"#;
        assert_eq!(submit(success)?, None);
        rpc_result::<()>("reconsiderblock", success)?;
        let rejection = r#"{"jsonrpc":"2.0","id":"suite","result":"duplicate"}"#;
        assert_eq!(submit(rejection)?.as_deref(), Some("duplicate"));
        let failure = r#"{"jsonrpc":"2.0","id":"suite","error":{"code":-22,"message":"Block decode failed"}}"#;
        assert_eq!(
            submit(failure).unwrap_err().to_string(),
            "bitcoind submitblock (-22): Block decode failed"
        );
        assert!(rpc_result::<Option<Confirmed>>("gettxout", failure).is_err());
        for invalid in [
            r#"{"jsonrpc":"2.0","id":"suite"}"#,
            r#"{"jsonrpc":"2.0","id":"suite","result":null,"error":{"code":-1,"message":"failed"}}"#,
            r#"{"jsonrpc":"2.0","id":"other","result":null}"#,
            r#"{"jsonrpc":"1.0","id":"suite","result":null}"#,
        ] {
            assert!(submit(invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn publication_is_the_exact_single_push_at_the_confirmed_outpoint() -> Result<()> {
        let payload = b"public payment data";
        let mut tx = spending(OutPoint::null(), vec![]);
        assert!(Publication::from_last_output(7, &tx).is_err());
        tx.output.push(TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        });
        assert!(read_data(&tx).is_err());
        tx.output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(payload),
        });
        let entry = Publication::from_last_output(7, &tx)?;
        assert_eq!(entry.height, 7);
        assert_eq!(entry.output, OutPoint::new(tx.compute_txid(), 1));
        assert_eq!(entry.payload, payload);

        tx.output[1].value = Amount::from_sat(1);
        assert!(read_data(&tx).is_err());
        tx.output[1].value = Amount::ZERO;
        tx.output[1].script_pubkey.push_slice(b"second push");
        assert!(read_data(&tx).is_err());
        Ok(())
    }
}
