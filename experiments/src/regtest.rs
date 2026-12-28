//! One disposable, disconnected node. There is no caller-supplied RPC endpoint.
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Address, Block, BlockHash, Network, Transaction, Txid, blockdata::constants::genesis_block,
    consensus::encode::serialize_hex,
};
use sba_indexer::{ChainSource, chain::rpc::BitcoinCoreRpc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    net::TcpListener,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use tempfile::TempDir;

struct Process {
    child: Child,
    data: TempDir,
}

impl Drop for Process {
    fn drop(&mut self) {
        // Also reap a child that failed during startup, before removing its data.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct Node {
    pub rpc: BitcoinCoreRpc,
    process: Process,
}

#[derive(Deserialize)]
struct NetworkInfo {
    subversion: String,
    networkactive: bool,
    connections: usize,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Admission {
    allowed: bool,
    reject_details: Option<String>,
}

impl Node {
    pub fn require_stock(&self) -> Result<()> {
        let info: NetworkInfo = self.call("getnetworkinfo", [(); 0])?;
        ensure!(
            info.subversion.starts_with("/Satoshi:"),
            "expected stock bitcoin core"
        );
        ensure!(!info.networkactive && info.connections == 0);
        Ok(())
    }

    pub fn start() -> Result<Self> {
        Self::launch("bitcoind")
    }

    pub fn pool() -> Result<Self> {
        Self::launch("glyphteck-pool-regtestd")
    }

    fn launch(executable: &str) -> Result<Self> {
        let data = tempfile::Builder::new()
            .prefix("glyphteck-regtest-")
            .tempdir()?;
        let port = TcpListener::bind(("127.0.0.1", 0))?.local_addr()?.port();
        let child = Command::new(executable)
            .args([
                "-regtest",
                "-server=1",
                "-networkactive=0",
                "-listen=0",
                "-dnsseed=0",
                "-discover=0",
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                "-dbcache=32",
                "-par=1",
                "-printtoconsole=0",
            ])
            .arg(format!("-datadir={}", data.path().display()))
            .arg(format!("-rpcport={port}"))
            .stdin(Stdio::null())
            .spawn()
            .with_context(|| format!("start {executable} from PATH"))?;
        let mut process = Process { child, data };
        let cookie = process.data.path().join("regtest/.cookie");
        let url = format!("http://127.0.0.1:{port}");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = process.child.try_wait()? {
                bail!("regtest node exited at startup ({status})");
            }
            if let Ok(rpc) = BitcoinCoreRpc::with_cookie(&url, &cookie)
                && let Ok(tip) = rpc.tip()
            {
                ensure!(
                    tip.height == 0 && tip.hash == genesis_block(Network::Regtest).block_hash()
                );
                let node = Self { rpc, process };
                let network: NetworkInfo = node.call("getnetworkinfo", [(); 0])?;
                ensure!(!network.networkactive && network.connections == 0);
                return Ok(node);
            }
            ensure!(
                Instant::now() < deadline,
                "regtest node did not become ready"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn call<T: DeserializeOwned>(&self, method: &str, params: impl Serialize) -> Result<T> {
        let result = self
            .rpc
            .call(method, serde_json::to_value(params)?)
            .with_context(|| method.to_owned())?;
        Ok(serde_json::from_value(result)?)
    }

    pub fn mine(&self, count: u32, to: &Address) -> Result<BlockHash> {
        let hashes: Vec<BlockHash> = self.call("generatetoaddress", (count, to.to_string()))?;
        ensure!(hashes.len() == count as usize);
        hashes.last().copied().context("no block mined")
    }

    pub fn block(&self, height: u32) -> Result<Block> {
        let hash = self.rpc.block_hash(height)?.context("missing block")?;
        Ok(self.rpc.block(&hash)?)
    }

    pub fn publish(&self, tx: &Transaction) -> Result<()> {
        let id: Txid = self.call("sendrawtransaction", [serialize_hex(tx)])?;
        ensure!(tx.compute_txid() == id);
        Ok(())
    }

    pub fn require_bad_signature(&self, tx: &Transaction) -> Result<()> {
        self.require_rejection(tx, "Invalid SHRINCS signature")
    }

    pub fn require_bad_pool_spend(&self, tx: &Transaction) -> Result<()> {
        self.require_rejection(tx, "Invalid shielded pool transition")
    }

    fn require_rejection(&self, tx: &Transaction, expected: &str) -> Result<()> {
        let [result]: [Admission; 1] = self.call("testmempoolaccept", [[serialize_hex(tx)]])?;
        let reason = result.reject_details.as_deref().unwrap_or_default();
        ensure!(
            !result.allowed && reason.contains(expected),
            "expected {expected}, got allowed={}, {reason}",
            result.allowed
        );
        Ok(())
    }

    pub fn require_spendable(&self, tx: &Transaction) -> Result<()> {
        let [result]: [Admission; 1] = self.call("testmempoolaccept", [[serialize_hex(tx)]])?;
        ensure!(
            result.allowed,
            "regtest spend refused: {:?}",
            result.reject_details
        );
        Ok(())
    }

    pub fn invalidate(&self, hash: BlockHash) -> Result<()> {
        self.call("invalidateblock", [hash])
    }

    pub fn reconsider(&self, hash: BlockHash) -> Result<()> {
        self.call("reconsiderblock", [hash])
    }

    pub fn submit(&self, block: &str) -> Result<()> {
        let error: Option<String> = self.call("submitblock", [block])?;
        ensure!(error.is_none(), "block rejected: {error:?}");
        Ok(())
    }

    /// Build a block directly so the control node's mempool policy cannot mask consensus.
    pub fn mine_explicit(&self, to: &Address, tx: &Transaction) -> Result<Block> {
        #[derive(Deserialize)]
        struct Mined {
            hash: BlockHash,
        }
        let mined: Mined = self.call("generateblock", (to.to_string(), [serialize_hex(tx)]))?;
        let block = self.rpc.block(&mined.hash)?;
        ensure!(block.txdata.get(1) == Some(tx) && block.txdata.len() == 2);
        Ok(block)
    }

    pub fn require_invalid_block(&self, block: &Block) -> Result<String> {
        let before = self.rpc.tip()?;
        ensure!(before.hash == block.header.prev_blockhash);
        let reason: Option<String> = self.call("submitblock", [serialize_hex(block)])?;
        let reason = reason.context("node accepted an unauthorized pool spend")?;
        ensure!(
            self.rpc.tip()?.hash == before.hash && reason.contains("script"),
            "unexpected block rejection: {reason}"
        );
        Ok(reason)
    }

    pub fn stop(mut self) -> Result<()> {
        let _: String = self.call("stop", [(); 0])?;
        ensure!(
            self.process.child.wait()?.success(),
            "unclean regtest shutdown"
        );
        Ok(())
    }
}
