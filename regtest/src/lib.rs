//! disconnected bitcoin core harness for fresh, disposable regtest chains.
#[cfg(test)]
mod anchors;
pub mod mempool;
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
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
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

/// What the local validating node can establish about this exact output.
/// Mempool spends are independent of this active-chain observation.
#[derive(Debug, PartialEq, Eq)]
pub enum CoinHistory {
    Missing,
    Unspent(u32),
    Spent(Transaction),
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
    id: &'a str,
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

impl<T> Response<T> {
    fn checked(self, method: &str, id: &str) -> Result<T> {
        ensure!(
            self.jsonrpc == RPC_VERSION && self.id == id,
            "wrong RPC response"
        );
        match (self.result, self.error) {
            (Some(value), None) => Ok(value),
            (None, Some(error)) => bail!("bitcoind {method} ({}): {}", error.code, error.message),
            _ => bail!("expected exactly one result or error for {method}"),
        }
    }
}

// The local node sends an HTTP/1.1 body of known size. Waiting for it
// to close the socket would also time its next disconnect sweep.
fn rpc_body(input: &mut impl BufRead) -> Result<String> {
    // A batch of 16 full blocks can carry 128,000,000 hex characters.
    const MAX_BODY: u64 = 128 * 1024 * 1024;
    let mut header = input.take(8 * 1024);
    let mut line = String::new();
    header.read_line(&mut line)?;
    let (status, reason) = line
        .strip_suffix("\r\n")
        .and_then(|s| s.strip_prefix("HTTP/1.1 "))
        .and_then(|s| s.split_once(' '))
        .context("invalid HTTP status")?;
    ensure!(
        matches!(status.as_bytes(), [b'2'..=b'5', b'0'..=b'9', b'0'..=b'9'])
            && !reason.contains('\r'),
        "invalid HTTP status"
    );
    let mut length = None;
    loop {
        line.clear();
        header.read_line(&mut line)?;
        let field = line
            .strip_suffix("\r\n")
            .context("incomplete HTTP headers")?;
        if field.is_empty() {
            break;
        }
        let (name, value) = field.split_once(':').context("invalid HTTP field")?;
        ensure!(
            !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !value.contains('\r'),
            "invalid HTTP field"
        );
        ensure!(
            !name.eq_ignore_ascii_case("Transfer-Encoding"),
            "unexpected transfer coding"
        );
        if name.eq_ignore_ascii_case("Content-Length") {
            let n = value.trim_matches([' ', '\t']);
            ensure!(
                length.is_none() && n.bytes().all(|b| b.is_ascii_digit()),
                "invalid HTTP length"
            );
            length = Some(n.parse::<u64>()?);
        }
    }
    let len = length.context("missing HTTP length")?;
    ensure!(len <= MAX_BODY, "oversized RPC reply");
    let mut body = String::new();
    let count = header.into_inner().take(len).read_to_string(&mut body)?;
    ensure!(count as u64 == len, "short RPC reply");
    Ok(body)
}

fn rpc_result<T: DeserializeOwned>(method: &str, body: &str) -> Result<T> {
    let reply: Response<T> =
        serde_json::from_str(body).with_context(|| format!("invalid bitcoind {method} reply"))?;
    reply.checked(method, REQUEST_ID)
}

// JSON-RPC allows responses in any order. Do not associate a filter with
// a height until each requested identifier has been seen exactly once.
fn batch_results<T: DeserializeOwned>(method: &str, body: &str, count: usize) -> Result<Vec<T>> {
    let replies: Vec<Response<T>> =
        serde_json::from_str(body).with_context(|| format!("invalid bitcoind {method} batch"))?;
    ensure!(
        count > 0 && replies.len() == count,
        "wrong RPC batch length"
    );
    let mut result: Vec<_> = (0..count).map(|_| None).collect();
    for reply in replies {
        let i = reply.id.parse::<usize>()?;
        let slot = result.get_mut(i).context("unknown RPC id")?;
        ensure!(slot.is_none(), "duplicate RPC id");
        *slot = Some(reply.checked(method, &i.to_string())?);
    }
    result
        .into_iter()
        .collect::<Option<Vec<T>>>()
        .context("missing RPC id")
}

#[derive(Deserialize)]
struct Basic {
    filter: String,
    header: String,
}

impl Basic {
    fn decode(self) -> Result<(bitcoin::bip158::BlockFilter, bitcoin::bip158::FilterHeader)> {
        Ok((
            bitcoin::bip158::BlockFilter {
                content: hex::decode(self.filter)?,
            },
            self.header.parse()?,
        ))
    }
}

fn decode_header(hash: bitcoin::BlockHash, raw: &str) -> Result<bitcoin::block::Header> {
    let header: bitcoin::block::Header = deserialize(&hex::decode(raw)?)?;
    ensure!(header.block_hash() == hash, "wrong block header");
    Ok(header)
}

fn decode_block(hash: bitcoin::BlockHash, raw: &str) -> Result<Block> {
    let block: Block = deserialize(&hex::decode(raw)?)?;
    ensure!(block.block_hash() == hash, "wrong block");
    Ok(block)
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
    blocks: u32,
    headers: i64,
    initialblockdownload: bool,
    bestblockhash: bitcoin::BlockHash,
}

impl Blockchain {
    fn tip(self, chain: &str) -> Result<(u32, bitcoin::BlockHash)> {
        ensure!(self.chain == chain, "unexpected bitcoin network");
        Ok((self.blocks, self.bestblockhash))
    }
}

/// A live wallet needs the selected branch caught up to this node's own
/// headers. This does not establish connectivity or global freshness.
pub fn check_chain_tip(json: &[u8], chain: &str) -> Result<(u32, bitcoin::BlockHash)> {
    let info: Blockchain = serde_json::from_slice(json)?;
    ensure!(
        !info.initialblockdownload && info.headers == i64::from(info.blocks),
        "node is still synchronizing"
    );
    info.tip(chain)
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
    #[serde(rename = "package-error")]
    package_error: Option<String>,
}

impl Acceptance {
    fn check(self, tx: &Transaction, fee: u64) -> Result<()> {
        ensure!(
            self.txid == tx.compute_txid().to_string()
                && self.wtxid == tx.compute_wtxid().to_string(),
            "mempool response for a different transaction"
        );
        ensure!(
            self.allowed == Some(true) && self.package_error.is_none(),
            "core mempool rejection: {:?}",
            self.reason.or(self.package_error)
        );
        ensure!(
            self.vsize == Some(tx.vsize())
                && sats(&self.fees.context("missing mempool fees")?.base)? == fee,
            "core disagrees with the signed payment"
        );
        Ok(())
    }
}

/// Confirm each exact txid, witness id, virtual size and fee in a dry run.
/// Accepting a package neither relays it nor guarantees future confirmation.
pub fn check_package_result(json: &[u8], spends: &[(&Transaction, u64)]) -> Result<()> {
    let results: Vec<Acceptance> = serde_json::from_slice(json)?;
    check_acceptance(results, spends)
}

fn check_acceptance(results: Vec<Acceptance>, spends: &[(&Transaction, u64)]) -> Result<()> {
    ensure!(
        !spends.is_empty() && spends.len() == results.len(),
        "incomplete package response"
    );
    for (decision, (tx, fee)) in results.into_iter().zip(spends) {
        decision.check(tx, *fee)?;
    }
    Ok(())
}
#[derive(Deserialize)]
struct Fees {
    base: Box<RawValue>,
}
#[derive(Deserialize)]
struct Confirmed {
    bestblock: bitcoin::BlockHash,
    confirmations: u32,
    value: Box<RawValue>,
    #[serde(rename = "scriptPubKey")]
    script: PublicScript,
}
#[derive(Deserialize)]
struct PublicScript {
    hex: String,
}

/// bitcoin-cli prints an empty line for a null JSON-RPC result. A missing
/// output is never evidence that a previously signed payment confirmed.
pub fn check_unspent_result(json: &[u8], coin: &Coin, tip: bitcoin::BlockHash) -> Result<bool> {
    if json.iter().all(u8::is_ascii_whitespace) {
        return Ok(false);
    }
    unspent_at(serde_json::from_slice(json)?, coin, tip)
}

fn unspent_at(found: Option<Confirmed>, coin: &Coin, tip: bitcoin::BlockHash) -> Result<bool> {
    if let Some(out) = &found {
        ensure!(
            out.bestblock == tip,
            "output belongs to a different chain tip"
        );
    }
    Ok(checked_depth(found, coin)?.is_some())
}

fn checked_depth(found: Option<Confirmed>, coin: &Coin) -> Result<Option<u32>> {
    let Some(out) = found else { return Ok(None) };
    ensure!(
        out.confirmations > 0
            && sats(&out.value)? == coin.sats()
            && hex::decode(out.script.hex)? == coin.output.script_pubkey.as_bytes(),
        "core disagrees with the confirmed output"
    );
    Ok(Some(out.confirmations))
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
    rpc_posts: AtomicUsize,
    rpc_nanos: AtomicU64,
    history_scans: AtomicUsize,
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
                "-blockfilterindex=basic",
                &format!("-datadir={}", dir.path().display()),
                &format!("-rpcport={port}"),
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
            ])
            // The participant's inherited control pipe belongs to its host.
            .stdin(Stdio::null())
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
            rpc_posts: AtomicUsize::new(0),
            rpc_nanos: AtomicU64::new(0),
            history_scans: AtomicUsize::new(0),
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
        let body = self.post(&Request {
            jsonrpc: RPC_VERSION,
            id: REQUEST_ID,
            method,
            params,
        })?;
        rpc_result(method, &body)
    }

    fn batch<T: DeserializeOwned>(
        &self,
        method: &str,
        params: &[impl Serialize],
    ) -> Result<Vec<T>> {
        let ids: Vec<_> = (0..params.len()).map(|i| i.to_string()).collect();
        let calls: Vec<_> = ids
            .iter()
            .zip(params)
            .map(|(id, params)| Request {
                jsonrpc: RPC_VERSION,
                id,
                method,
                params,
            })
            .collect();
        batch_results(method, &self.post(&calls)?, calls.len())
    }

    /// Completed local RPC transports on this handle. A batch is one POST.
    pub fn rpc_posts(&self) -> usize {
        self.rpc_posts.load(Ordering::Relaxed)
    }

    /// Cumulative time from connect through reading each complete response.
    pub fn rpc_time(&self) -> Duration {
        Duration::from_nanos(self.rpc_nanos.load(Ordering::Relaxed))
    }

    fn post(&self, request: &impl Serialize) -> Result<String> {
        let (started, mut response) = self.send_post(request)?;
        let body = rpc_body(&mut response)?;
        self.rpc_nanos
            .fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
        self.rpc_posts.fetch_add(1, Ordering::Relaxed);
        Ok(body)
    }

    fn send_post(&self, request: &impl Serialize) -> Result<(Instant, BufReader<TcpStream>)> {
        let cookie = Zeroizing::new(fs::read_to_string(&self.cookie_path)?);
        let auth = Zeroizing::new(Base64::encode_string(cookie.trim().as_bytes()));
        let body = serde_json::to_string(request)?;
        let rpc_start = Instant::now();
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
        Ok((rpc_start, BufReader::new(stream)))
    }

    pub fn height(&self) -> Result<u32> {
        self.rpc("getblockcount", EMPTY)
    }

    /// Read the height and block hash from a single chain snapshot.
    pub fn tip(&self) -> Result<(u32, bitcoin::BlockHash)> {
        let info: Blockchain = self.rpc("getblockchaininfo", EMPTY)?;
        info.tip("regtest")
    }

    /// Locate a confirmed spend on this disconnected node, including
    /// its witnesses and outputs. A filter hit alone proves nothing.
    pub fn confirmed_spend(&self, coin: &Coin) -> Result<Option<Transaction>> {
        Ok(match self.coin_history(coin)? {
            CoinHistory::Spent(tx) => Some(tx),
            CoinHistory::Missing | CoinHistory::Unspent(_) => None,
        })
    }

    /// Full filter scans requested for coin history on this isolated node.
    pub fn history_scans(&self) -> usize {
        self.history_scans.load(Ordering::Relaxed)
    }

    /// Distinguish a payment absent on this branch from a payment the
    /// recipient has already moved. Inspect matching active blocks in full.
    pub fn coin_history(&self, coin: &Coin) -> Result<CoinHistory> {
        #[derive(Deserialize)]
        struct Scan {
            completed: bool,
            from_height: u32,
            to_height: u32,
            relevant_blocks: Vec<bitcoin::BlockHash>,
        }
        #[derive(Deserialize)]
        struct Header {
            height: u32,
            confirmations: i32,
        }
        let tip = self.tip()?;
        if let Some(depth) = self.unspent_depth(coin)? {
            ensure!(self.tip()? == tip, "coin branch changed");
            return Ok(CoinHistory::Unspent(depth));
        }
        // getblockfilter waits for the index to catch up. scanblocks
        // alone can silently omit a range with an unavailable filter.
        self.basic_filter(tip.1)?;
        let descriptor = format!("raw({})", hex::encode(coin.output.script_pubkey.as_bytes()));
        self.history_scans.fetch_add(1, Ordering::Relaxed);
        let scan: Scan = self.rpc("scanblocks", ("start", [descriptor], 0, tip.0))?;
        ensure!(
            scan.completed && scan.from_height == 0 && scan.to_height == tip.0,
            "incomplete spend scan"
        );
        let mut funded = false;
        let mut spend = None;
        for hash in scan.relevant_blocks {
            let header: Header = self.rpc("getblockheader", (hash.to_string(), true))?;
            ensure!(
                header.confirmations > 0 && header.height <= tip.0,
                "detached spend block"
            );
            let block = self.block(header.height)?;
            ensure!(block.block_hash() == hash, "changed spend block");
            for tx in block.txdata {
                if tx.compute_txid() == coin.point.txid {
                    ensure!(
                        !funded && tx.output.get(coin.point.vout as usize) == Some(&coin.output),
                        "different funding output"
                    );
                    funded = true;
                }
                if tx
                    .input
                    .iter()
                    .any(|input| input.previous_output == coin.point)
                {
                    ensure!(funded && spend.is_none(), "unexpected spend");
                    spend = Some(tx);
                }
            }
        }
        ensure!(
            self.tip()? == tip && funded == spend.is_some(),
            "inconsistent spend scan"
        );
        Ok(spend.map_or(CoinHistory::Missing, CoinHistory::Spent))
    }

    /// Fetch the same BIP158 basic filter every wallet would receive.
    /// No addresses, scripts, transaction ids or viewing keys cross RPC.
    pub fn basic_filter(
        &self,
        hash: bitcoin::BlockHash,
    ) -> Result<(bitcoin::bip158::BlockFilter, bitcoin::bip158::FilterHeader)> {
        self.rpc::<Basic>("getblockfilter", (hash, "basic"))?
            .decode()
    }

    fn block_ids(&self, first: u32, last: u32) -> Result<Vec<bitcoin::BlockHash>> {
        let heights: Vec<_> = (first..=last).map(|h| [h]).collect();
        self.batch("getblockhash", &heights)
    }

    /// The disposable recording profiles identify their funding block
    /// from the first non-coinbase transaction. Read only the header
    /// metadata when checking the shape of a long coinbase prefix.
    pub fn transaction_counts(&self, through: u32) -> Result<Vec<usize>> {
        #[derive(Deserialize)]
        struct Summary {
            hash: bitcoin::BlockHash,
            height: u32,
            #[serde(rename = "nTx")]
            count: usize,
        }
        let mut counts = Vec::new();
        const WIDTH: u32 = 128;
        for first in (1..=through).step_by(WIDTH as usize) {
            let last = through.min(first.saturating_add(WIDTH - 1));
            let hashes = self.block_ids(first, last)?;
            let summaries: Vec<Summary> = self.batch(
                "getblockheader",
                &hashes.iter().map(|h| (h, true)).collect::<Vec<_>>(),
            )?;
            for (hash, row) in hashes.into_iter().zip(summaries) {
                ensure!(
                    row.hash == hash && row.height as usize == counts.len() + 1 && row.count > 0,
                    "wrong block summary"
                );
                counts.push(row.count);
            }
        }
        Ok(counts)
    }

    /// Retrieve a public range of headers and compact filters in bounded
    /// batches. The wallet checks the two chains against its checkpoints
    /// before requesting any matching blocks.
    pub fn basic_frames(
        &self,
        start: u32,
        end: u32,
    ) -> Result<Vec<(bitcoin::block::Header, bitcoin::bip158::BlockFilter)>> {
        const WIDTH: u32 = 128;
        ensure!(start <= end, "empty filter interval");
        let mut frames = Vec::new();
        for first in (start..=end).step_by(WIDTH as usize) {
            let last = end.min(first.saturating_add(WIDTH - 1));
            let hashes = self.block_ids(first, last)?;
            let headers: Vec<String> = self.batch(
                "getblockheader",
                &hashes.iter().map(|h| (h, false)).collect::<Vec<_>>(),
            )?;
            let filters: Vec<Basic> = self.batch(
                "getblockfilter",
                &hashes.iter().map(|h| (h, "basic")).collect::<Vec<_>>(),
            )?;
            for ((hash, raw), filter) in hashes.into_iter().zip(headers).zip(filters) {
                frames.push((decode_header(hash, &raw)?, filter.decode()?.0));
            }
        }
        Ok(frames)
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

    /// A compact filter scan needs full blocks only for matching pages.
    pub fn header(&self, height: u32) -> Result<bitcoin::block::Header> {
        let hash: bitcoin::BlockHash = self.rpc("getblockhash", [height])?;
        let raw: String = self.rpc("getblockheader", (hash, false))?;
        decode_header(hash, &raw)
    }

    /// Ask the local validating node for the undo data of an included
    /// spend. A block hash selects the transaction without a tx index.
    pub fn spent_inputs(&self, tx: &Transaction, block: bitcoin::BlockHash) -> Result<Vec<Coin>> {
        #[derive(Deserialize)]
        struct Detail {
            in_active_chain: bool,
            blockhash: bitcoin::BlockHash,
            hex: String,
            vin: Vec<Input>,
        }
        #[derive(Deserialize)]
        struct Input {
            txid: bitcoin::Txid,
            vout: u32,
            prevout: Previous,
        }
        #[derive(Deserialize)]
        struct Previous {
            value: Box<RawValue>,
            #[serde(rename = "scriptPubKey")]
            script: PublicScript,
        }
        let detail: Detail = self.rpc(
            "getrawtransaction",
            (tx.compute_txid().to_string(), 2, block.to_string()),
        )?;
        ensure!(
            detail.in_active_chain
                && detail.blockhash == block
                && detail.hex == serialize_hex(tx)
                && detail.vin.len() == tx.input.len(),
            "wrong confirmed spend"
        );
        detail
            .vin
            .into_iter()
            .zip(&tx.input)
            .map(|(item, input)| {
                let point = OutPoint::new(item.txid, item.vout);
                ensure!(input.previous_output == point, "wrong previous output");
                Ok(Coin {
                    point,
                    output: TxOut {
                        value: Amount::from_sat(sats(&item.prevout.value)?),
                        script_pubkey: bitcoin::ScriptBuf::from_bytes(hex::decode(
                            item.prevout.script.hex,
                        )?),
                    },
                })
            })
            .collect()
    }

    pub fn block(&self, height: u32) -> Result<Block> {
        let hash: bitcoin::BlockHash = self.rpc("getblockhash", [height])?;
        let raw: String = self.rpc("getblock", (hash, 0))?;
        decode_block(hash, &raw)
    }

    pub fn blocks(&self, through: u32) -> Result<Vec<String>> {
        let tip = self.tip()?;
        ensure!(tip.0 == through, "unexpected chain height");
        let genesis = self.rpc("getblockhash", [0])?;
        self.blocks_after((0, genesis), tip)
    }

    /// Read the suffix following an already verified block. The first new
    /// header must link to that block and the final tip must still be live.
    pub fn blocks_after(
        &self,
        anchor: (u32, bitcoin::BlockHash),
        tip: (u32, bitcoin::BlockHash),
    ) -> Result<Vec<String>> {
        let (height, mut parent) = anchor;
        let through = tip.0;
        ensure!(height <= through, "reversed block range");
        let mut result = Vec::new();
        // Full blocks can be much larger than headers or compact filters.
        const WIDTH: u32 = 16;
        for previous in (height..through).step_by(WIDTH as usize) {
            let first = previous + 1;
            let hashes = self.block_ids(first, through.min(first.saturating_add(WIDTH - 1)))?;
            let blocks: Vec<String> = self.batch(
                "getblock",
                &hashes.iter().map(|h| (h, 0)).collect::<Vec<_>>(),
            )?;
            for (hash, raw) in hashes.into_iter().zip(blocks) {
                let block = decode_block(hash, &raw)?;
                ensure!(block.header.prev_blockhash == parent, "disconnected block");
                result.push(serialize_hex(&block));
                parent = hash;
            }
        }
        ensure!(
            parent == tip.1 && self.tip()? == tip,
            "changed recording branch"
        );
        Ok(result)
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

    /// Ask the local node to check the complete spend without broadcasting it.
    pub fn check_spend(&self, tx: &Transaction, expected_fee: u64) -> Result<()> {
        self.acceptance(tx)?.check(tx, expected_fee)
    }

    /// Dry-run dependent transactions together without populating the mempool.
    pub fn check_package(&self, spends: &[(&Transaction, u64)]) -> Result<()> {
        let transactions = spends
            .iter()
            .map(|(tx, _)| serialize_hex(*tx))
            .collect::<Vec<_>>();
        let results = self.rpc("testmempoolaccept", [transactions])?;
        check_acceptance(results, spends)
    }

    /// A reorg may move ancestors back into the local mempool. Identify
    /// its exact signed prefix and test only the remaining descendants.
    /// No transaction is submitted. This disconnected harness can read
    /// the entire small, private regtest mempool in one RPC snapshot.
    pub fn check_relay(&self, path: &[(&Transaction, u64)]) -> Result<usize> {
        #[derive(Deserialize)]
        struct Entry {
            wtxid: String,
            vsize_bip141: usize,
            fees: Fees,
        }
        ensure!(!path.is_empty(), "empty relay path");
        let mempool: std::collections::BTreeMap<String, Entry> =
            self.rpc("getrawmempool", [true])?;
        let mut prefix = 0;
        for (i, &(tx, fee)) in path.iter().enumerate() {
            if i > 0 {
                ensure!(
                    tx.input.len() == 1
                        && tx.input[0].previous_output.txid == path[i - 1].0.compute_txid(),
                    "disconnected relay path"
                );
            }
            if let Some(present) = mempool.get(&tx.compute_txid().to_string()) {
                ensure!(
                    i == prefix
                        && present.wtxid == tx.compute_wtxid().to_string()
                        && present.vsize_bip141 == tx.vsize()
                        && sats(&present.fees.base)? == fee,
                    "mempool differs from the signed path"
                );
                prefix += 1;
            }
        }
        if prefix < path.len() {
            self.check_package(&path[prefix..])?;
        }
        Ok(prefix)
    }

    pub fn unspent(&self, coin: &Coin) -> Result<bool> {
        Ok(self.unspent_depth(coin)?.is_some())
    }

    /// Current branch only. Relative locks follow the actual depth of this
    /// exact output, including if the transaction confirms at a new height.
    pub fn unspent_depth(&self, coin: &Coin) -> Result<Option<u32>> {
        checked_depth(self.confirmed(coin)?, coin)
    }

    pub fn unspent_at(&self, coin: &Coin, tip: bitcoin::BlockHash) -> Result<bool> {
        unspent_at(self.confirmed(coin)?, coin, tip)
    }

    fn confirmed(&self, coin: &Coin) -> Result<Option<Confirmed>> {
        self.rpc(
            "gettxout",
            (coin.point.txid.to_string(), coin.point.vout, false),
        )
    }

    /// Submit one checked transaction to this disconnected node without mining.
    pub fn admit(&self, tx: &Transaction, expected_fee: u64) -> Result<()> {
        self.check_spend(tx, expected_fee)?;
        let txid: String = self.rpc("sendrawtransaction", [serialize_hex(tx)])?;
        ensure!(
            txid == tx.compute_txid().to_string(),
            "unexpected transaction id"
        );
        Ok(())
    }

    /// Admission to this node's mempool never implies confirmation.
    pub fn admit_package(
        &self,
        parent: (&Transaction, u64),
        child: (&Transaction, u64),
    ) -> Result<()> {
        #[derive(Deserialize)]
        struct Package {
            package_msg: String,
        }
        ensure!(
            child
                .0
                .input
                .iter()
                .any(|i| i.previous_output.txid == parent.0.compute_txid()),
            "unrelated package"
        );
        self.check_package(&[parent, child])?;
        let answer: Package = self.rpc(
            "submitpackage",
            [[serialize_hex(parent.0), serialize_hex(child.0)]],
        )?;
        ensure!(
            answer.package_msg == "success",
            "package rejected: {}",
            answer.package_msg
        );
        Ok(())
    }

    /// Submit both transactions together and check every byte in the block.
    pub fn mine_package(
        &self,
        parent: (&Transaction, u64),
        child: (&Transaction, u64),
        expected_height: u32,
    ) -> Result<()> {
        self.admit_package(parent, child)?;
        self.mine_empty(1)?;
        let block = self.block(expected_height)?;
        ensure!(
            block.txdata.len() == 3 && &block.txdata[1] == parent.0 && &block.txdata[2] == child.0,
            "mined a different package"
        );
        Ok(())
    }

    /// Replace the runner's own unconfirmed transaction on an isolated
    /// node. Both transactions must pass the node's usual policy checks.
    pub fn replace_and_mine(
        &self,
        original: (&Transaction, u64),
        replacement: (&Transaction, u64),
        expected_height: u32,
    ) -> Result<()> {
        let (before, fee) = original;
        let (after, raised) = replacement;
        ensure!(
            raised > fee && !before.input.is_empty() && after.input.starts_with(&before.input),
            "changed original inputs"
        );
        self.admit(before, fee)?;
        self.broadcast_and_mine(after, expected_height, raised)?;
        let mined = self.block(expected_height)?;
        ensure!(mined.txdata.len() == 2 && mined.txdata[1] != *before);
        Ok(())
    }

    pub fn broadcast_and_mine(
        &self,
        tx: &Transaction,
        expected_height: u32,
        expected_fee: u64,
    ) -> Result<()> {
        self.admit(tx, expected_fee)?;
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
    fn a_deposit_must_match_the_confirmed_unspent_output_exactly() -> Result<()> {
        let coin = Coin {
            point: OutPoint::null(),
            output: TxOut {
                value: Amount::from_sat(12_345),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            },
        };
        let best = "29".repeat(32);
        let tip = best.parse()?;
        let raw = format!(
            r#"{{"bestblock":"{best}","confirmations":1,"value":0.00012345,"scriptPubKey":{{"hex":"51"}}}}"#
        );
        assert!(check_unspent_result(raw.as_bytes(), &coin, tip)?);
        assert!(check_unspent_result(raw.as_bytes(), &coin, "31".repeat(32).parse()?).is_err());
        for missing in [b"\n".as_slice(), b"null"] {
            assert!(!check_unspent_result(missing, &coin, tip)?);
        }
        for invalid in [
            raw.replace("bestblock", "other"),
            raw.replace("confirmations\":1", "confirmations\":0"),
            raw.replace("0.00012345", "0.00012346"),
            raw.replace("\"51\"", "\"52\""),
        ] {
            assert!(check_unspent_result(invalid.as_bytes(), &coin, tip).is_err());
        }
        Ok(())
    }

    #[test]
    fn chain_observations_bind_height_hash_and_network() -> Result<()> {
        let reply = |hash: &str| {
            format!(
                r#"{{"chain":"signet","blocks":123,"headers":123,"initialblockdownload":false,"bestblockhash":"{hash}"}}"#
            )
        };
        let hash = "47".repeat(32);
        let data = reply(&hash);
        let tip = check_chain_tip(data.as_bytes(), "signet")?;
        assert_eq!(tip, (123, hash.parse()?));
        assert!(check_chain_tip(data.as_bytes(), "regtest").is_err());
        let other = reply(&"18".repeat(32));
        assert_ne!(check_chain_tip(other.as_bytes(), "signet")?, tip);
        for syncing in [
            data.replace("false", "true"),
            data.replace(r#""headers":123"#, r#""headers":124"#),
            data.replace(r#""headers":123"#, r#""headers":-1"#),
            data.replace("headers", "unknown"),
            data.replace("initialblockdownload", "unknown"),
        ] {
            assert!(check_chain_tip(syncing.as_bytes(), "signet").is_err());
        }
        Ok(())
    }

    #[test]
    fn rpc_responses_end_at_the_declared_byte_count() -> Result<()> {
        struct Fragmented<'a>(&'a [u8]);

        impl Read for Fragmented<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                assert!(!self.0.is_empty(), "read past the end of the frame");
                let n = buf.len().min(3);
                self.0.read(&mut buf[..n])
            }
        }

        let body = r#"{"jsonrpc":"2.0","id":"suite","result":"β"}"#;
        let frame = format!(
            "HTTP/1.1 200 OK\r\ncontent-length:\t{}\r\n\r\n{body}",
            body.len()
        );
        let mut fragmented = BufReader::new(Fragmented(frame.as_bytes()));
        let reply = rpc_body(&mut fragmented)?;
        assert_eq!(reply, body);
        assert_eq!(rpc_result::<String>("message", &reply)?, "β");
        let mut remaining = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}next".as_slice();
        assert_eq!(rpc_body(&mut remaining)?, "{}");
        assert_eq!(remaining, b"next");

        for field in [
            "X: y",
            "Content-Length: 3",
            "Content-Length: +2",
            "Content-Length: 2, 2",
            "Content-Length: 2\r\ncontent-length: 2",
            "Content-Length: 2\r\nContent-Length: 3",
            "Content-Length: 2\r\nTransfer-Encoding: chunked",
            "Content-Length: 2\r\n invalid",
            "Content-Length: 2\r\nContent-Length : 2",
            "Content-Length: 18446744073709551616",
        ] {
            let raw = format!("HTTP/1.1 200 OK\r\n{field}\r\n\r\n{{}}");
            assert!(rpc_body(&mut raw.as_bytes()).is_err(), "{field}");
        }
        for invalid in [
            "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n",
            "HTTP/1.1 200 OK\nContent-Length: 2\n\n{}",
        ] {
            assert!(rpc_body(&mut invalid.as_bytes()).is_err());
        }
        let mut oversized = b"HTTP/1.1 200 OK\r\nContent-Length: 134217729\r\n\r\n".as_slice();
        assert_eq!(
            rpc_body(&mut oversized).unwrap_err().to_string(),
            "oversized RPC reply"
        );
        let big = format!(
            "HTTP/1.1 200 OK\r\nX: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            "a".repeat(8192)
        );
        assert!(rpc_body(&mut big.as_bytes()).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires isolated stock bitcoind on PATH"]
    fn batched_regtest_reads_match_individual_calls_across_rollback() -> Result<()> {
        let node = RegtestNode::start(Engine::Stock)?;
        node.mine_empty(130)?;
        let tip = node.tip()?;
        // Only this control waits for the socket to close. Measure both
        // endpoints of the same response, with no second query between them.
        let method = "getblockchaininfo";
        let (started, mut response) = node.send_post(&Request {
            jsonrpc: RPC_VERSION,
            id: REQUEST_ID,
            method,
            params: EMPTY,
        })?;
        let body = rpc_body(&mut response)?;
        let framed = started.elapsed();
        assert_eq!(response.read(&mut [0])?, 0);
        let closed = started.elapsed();
        assert_eq!(
            rpc_result::<Blockchain>(method, &body)?.tip("regtest")?,
            tip
        );
        println!(
            "single RPC   {} body bytes   frame {framed:?}   through EOF {closed:?}   extra wait {:?}",
            body.len(),
            closed - framed
        );

        node.basic_filter(tip.1)?;
        let start = Instant::now();
        let mut expected = Vec::new();
        for height in 1..=tip.0 {
            let header = node.header(height)?;
            expected.push((header, node.basic_filter(header.block_hash())?.0.content));
        }
        let individual = start.elapsed();
        let start = Instant::now();
        let frames = node.basic_frames(1, tip.0)?;
        let batched = start.elapsed();
        assert_eq!(frames.len(), expected.len());
        for ((header, filter), (wanted, content)) in frames.iter().zip(&expected) {
            assert_eq!(header, wanted);
            assert_eq!(&filter.content, content);
        }
        println!(
            "{} header and filter pairs   {:?} individual RPCs   {:?} batched",
            tip.0, individual, batched
        );
        assert!(node.basic_frames(2, 1).is_err());
        assert_eq!(node.transaction_counts(tip.0)?, vec![1; 130]);
        let blocks = node.blocks(tip.0)?;
        for h in [1, 16, 17, 128, 129, 130] {
            assert_eq!(blocks[h as usize - 1], serialize_hex(&node.block(h)?));
        }
        let anchor = (113, node.header(113)?.block_hash());
        assert_eq!(node.blocks_after(anchor, tip)?, blocks[113..]);
        assert!(node.blocks_after(tip, tip)?.is_empty());
        assert!(node.blocks_after(tip, anchor).is_err());
        assert!(node.blocks_after((113, tip.1), tip).is_err());
        node.check_rollback(128, |short| {
            assert!(short.blocks(tip.0).is_err());
            assert_eq!(short.blocks(127)?, blocks[..127]);
            assert_eq!(short.blocks_after(anchor, short.tip()?)?, blocks[113..127]);
            Ok(())
        })?;
        assert_eq!(node.blocks(tip.0)?, blocks);
        node.stop()
    }

    #[test]
    fn batched_rpc_results_bind_every_response_to_one_request() -> Result<()> {
        let read = |a: &str, b: &str| batch_results::<u32>("heights", &format!("[{a},{b}]"), 2);
        let a = r#"{"jsonrpc":"2.0","id":"0","result":12}"#;
        let b = r#"{"jsonrpc":"2.0","id":"1","result":13}"#;
        assert_eq!(read(b, a)?, vec![12, 13]);
        assert!(batch_results::<u32>("heights", &format!("[{a}]"), 2).is_err());
        assert!(batch_results::<u32>("heights", "[]", 0).is_err());
        for bad in [
            a,
            r#"{"jsonrpc":"2.0","id":"01","result":13}"#,
            r#"{"jsonrpc":"2.0","id":"2","result":13}"#,
            r#"{"jsonrpc":"1.0","id":"1","result":13}"#,
            r#"{"jsonrpc":"2.0","id":"1","error":{"code":-1,"message":"failed"}}"#,
            r#"{"jsonrpc":"2.0","id":"1"}"#,
        ] {
            assert!(read(a, bad).is_err());
        }
        Ok(())
    }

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
