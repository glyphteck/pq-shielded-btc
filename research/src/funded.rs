//! Funded payment programs on disconnected regtest. Creation uses local
//! instructions. Public replay follows state outpoints and verified events.
pub use crate::chain::RATE;
use crate::{
    chain::{Locked, PROOF_FEE, metadata, mine, owner_fee, state_fee},
    participant::{Account, Expected, Funding, Intent, Key},
    program::{Images, Programs},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Address, BlockHash, Network, Transaction};
use glyphteck_binding::Hash;
use glyphteck_delivery::recovery::Store;
use glyphteck_payments::{
    Delivery,
    pool::{self, Deposit, Pool},
    split::{self, Split},
};
use glyphteck_regtest::{Coin, Engine, Publication, RegtestNode as Node};
use serde::{Deserialize, Serialize};
use std::path::Path;

mod plan;
mod reader;
pub use plan::create;
pub(crate) use plan::{check_deposit, check_payout};
use reader::History;
#[cfg(test)]
#[path = "../tests/rounds/funded.rs"]
mod tests;

pub(crate) const SUBSIDY: u64 = 5_000_000_000;
// The exerciser funds each wallet from one full-subsidy regtest coinbase.
pub(crate) const HALVING_INTERVAL: u32 = 150;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Round {
    blocks: Vec<String>,
}

pub(crate) struct Ledger {
    pub tip: Locked<Pool>,
    pub deliveries: Vec<Delivery>,
}

impl Ledger {
    pub fn opening(image: Hash, coin: &Coin, tx: &Transaction) -> Result<Self> {
        let deposit: Deposit = metadata(tx)?;
        Ok(Self {
            tip: Locked::<Pool>::read_opening(tx, image, coin, &deposit)?,
            deliveries: vec![deposit.delivery()],
        })
    }

    pub fn start(
        node: &Node,
        height: u32,
        image: Hash,
        source: Funding,
        amount: u64,
    ) -> Result<Self> {
        let tx = source.deposit(amount, None)?;
        let ledger = Self::opening(image, &source.coin, &tx)?;
        ensure!(ledger.tip.coin.sats() == amount, "opening deposit changed");
        mine(node, &tx, height, owner_fee(&tx))?;
        Ok(ledger)
    }

    pub fn add(&mut self, node: &Node, height: u32, source: Funding, amount: u64) -> Result<()> {
        let tx = source.deposit(amount, Some(&self.tip))?;
        mine(node, &tx, height, state_fee(true))?;
        let event = self.apply(&tx, Some(&source.coin))?;
        ensure!(matches!(event, pool::Event::Deposit(d) if d.value == amount));
        Ok(())
    }

    pub fn apply(&mut self, tx: &Transaction, extra: Option<&Coin>) -> Result<pool::Event> {
        let (next, event) = self.tip.read(tx, extra)?;
        match &event {
            pool::Event::Deposit(d) => self.deliveries.push(d.delivery()),
            pool::Event::Spend { notes, .. } => self.deliveries.extend(notes.iter().cloned()),
        }
        self.tip = next.context("expected remaining pool balance")?;
        Ok(event)
    }

    pub fn check(&self, who: &Account, expected: Expected) -> Result<()> {
        who.check(&self.tip, &self.deliveries, expected)
    }

    pub(crate) fn pay(
        &mut self,
        node: &Node,
        payer: &Account,
        intent: Intent,
    ) -> Result<Transaction> {
        let expected = match &intent {
            Intent::Pay { withdrawal, .. } => Some(*withdrawal),
            Intent::Close => None,
        };
        let tx = payer.spend(&self.tip, &self.deliveries, intent)?;
        mine(node, &tx, node.height()? + 1, PROOF_FEE)?;
        let event = self.apply(&tx, None)?;
        let pool::Event::Spend { payout, .. } = event else {
            anyhow::bail!("expected pool spend")
        };
        match expected {
            Some(sats) => ensure!(payout.map(|p| p.sats) == sats, "unexpected payout"),
            None => ensure!(payout.is_some(), "missing withdrawal"),
        }
        Ok(tx)
    }
}

/// Assign one fixed funding address per named device. Restarting a round
/// imports the same mature coinbases before replaying any signed payments.
pub(crate) fn fund(store: &Store, count: u32) -> Result<(Node, Vec<Account>, Vec<Funding>)> {
    ensure!(
        (1..HALVING_INTERVAL).contains(&count),
        "expected full-subsidy funding coins"
    );
    let mut owners = Vec::new();
    let mut keys = Vec::new();
    let mut addresses = Vec::new();
    for i in 1..=count {
        let owner = Account::new(store, &format!("source-{i}"))?;
        let key = owner.funding()?;
        addresses.push(Address::from_script(
            &key.output(SUBSIDY).script_pubkey,
            Network::Regtest,
        )?);
        keys.push(key);
        owners.push(owner);
    }
    let node = Node::matured(Engine::Proof, store, &addresses)?;
    let mut coins = Vec::new();
    for (i, key) in keys.into_iter().enumerate() {
        let coin = Coin::at(&node.block(u32::try_from(i + 1)?)?.txdata[0], 0)?;
        ensure!(coin.output == key.output(SUBSIDY));
        coins.push(Funding { key, coin });
    }
    Ok((node, owners, coins))
}

pub(crate) fn restore_pool(node: &Node) -> Result<Ledger> {
    History::read(node)?.pool.context("missing pool")
}

pub(crate) fn payout_key(owner: &Account, tx: &Transaction) -> Result<Key> {
    let witness = &tx.input.last().context("missing spend")?.witness;
    ensure!(witness.len() == 4);
    let event: pool::Event = borsh::from_slice(&witness[2])?;
    let pool::Event::Spend {
        nullifiers,
        payout: Some(p),
        ..
    } = event
    else {
        anyhow::bail!("missing pool payout")
    };
    let key = owner.payout(*nullifiers.first().context("missing nullifier")?)?;
    ensure!(key.root() == p.root);
    Ok(key)
}

/// Measurements from confirmed transactions, including the actual fees paid.
#[derive(Default)]
pub struct Costs {
    pub vbytes: u64,
    /// Miner fees in sats.
    pub fees: u64,
    pub proofs: usize,
    /// Bytes in proof witness elements alone.
    pub bytes: usize,
    pub signatures: usize,
}

impl Costs {
    fn record(&mut self, tx: &Transaction, fee: u64, previous: &[Coin]) {
        self.vbytes += tx.vsize() as u64;
        self.fees += fee;
        for (input, coin) in tx.input.iter().zip(previous) {
            if glyphteck_binding::is_proof(coin.output.script_pubkey.as_bytes()) {
                self.proofs += 1;
                self.bytes += input.witness[3].len();
            } else {
                self.signatures += 1;
            }
        }
    }
}

/// Public results from replaying a pool and any independent split on the research node.
pub struct Receipt {
    pub tip: BlockHash,
    pub blocks: usize,
    /// Number of confirmed transactions excluding coinbases.
    pub spends: usize,
    /// Pool and split opening data in chain order. Later events use witnesses.
    pub publications: Vec<Publication>,
    pub pool_image: Hash,
    /// Pinned split verifier. `split.proofs` is zero when no split ran.
    pub split_image: Hash,
    pub backing_sats: u64,
    pub change_sats: u64,
    pub collected_sats: u64,
    pub live_outputs: usize,
    /// Sum of every group below, including both programs.
    pub all: Costs,
    pub deposits: Costs,
    /// Pool spends without a public payout.
    pub transfers: Costs,
    /// Pool spends with a public payout, which may also transfer private value.
    pub withdrawals: Costs,
    pub collections: Costs,
    pub split: Costs,
}

impl Round {
    /// Load a public JSON file, bounded to 16 MiB. Validation happens in [`Self::replay`].
    pub fn read(path: impl AsRef<Path>) -> Result<Self> {
        glyphteck_regtest::round::read(path.as_ref())
    }

    /// Raw block hex in height order, starting immediately after genesis.
    pub fn blocks(&self) -> &[String] {
        &self.blocks
    }

    /// Validate the exact blocks on a new research node. All accounting
    /// comes from confirmed transactions and pinned program identities.
    pub fn replay(&self) -> Result<Receipt> {
        let node = Node::import(Engine::Proof, &self.blocks)?;
        ensure!(
            node.blocks(u32::try_from(self.blocks.len())?)? == self.blocks,
            "unexpected branch"
        );
        let history = History::read(&node)?;
        let receipt = history.finish(&node)?;
        node.stop()?;
        Ok(receipt)
    }
}
