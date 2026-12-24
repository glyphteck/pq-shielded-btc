//! A bounded round of shielded notes, settled once on ordinary Bitcoin Core.
use crate::{
    chain::{BASE, Chain, READY, Receipt, SETTLED, SOURCES, tip},
    joint,
    participant::{Agent, Key},
    pqsb::{Destination, Purpose, destination, fee},
    settlement::{EXITS, PARTICIPANTS, PRINCIPAL, Row},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Address, Network, ScriptBuf, Transaction};
use glyphteck_delivery::recovery::Store;
use glyphteck_regtest::{Coin, Engine, RegtestNode, relay};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::Path, time::Instant};

/// Public blocks and the script evidence needed for the unspent outputs.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StockRound {
    /// Hex-encoded consensus blocks, starting at height one.
    pub blocks: Vec<String>,
    /// Hex witness scripts ordered by their P2WSH programs.
    pub unspent_scripts: Vec<String>,
}

impl StockRound {
    /// Load a public JSON file, bounded to 16 MiB. Validation happens in [`Self::replay`].
    pub fn read(path: impl AsRef<Path>) -> Result<Self> {
        glyphteck_regtest::round::read(path.as_ref())
    }

    /// Check the exact blocks on a fresh stock node, then return the public
    /// payment data and balances that a separate reader can reconcile.
    pub fn replay(&self) -> Result<Receipt> {
        ensure!(
            self.blocks.len() == tip() as usize,
            "unexpected block count"
        );
        let node = RegtestNode::import(Engine::Stock, &self.blocks)?;
        let chain = Chain::read(&node)?;
        ensure!(chain.blocks == self.blocks, "unexpected branch");
        let receipt = chain.verify(&node, &self.unspent_scripts)?;
        node.stop()?;
        Ok(receipt)
    }
}

/// Collect only public script preimages. With spent keys the witness already
/// supplies this evidence, so only the still-live subset goes in the fixture.
struct Catalog<'a> {
    issued: BTreeMap<Destination, String>,
    store: &'a Store,
}

impl Catalog<'_> {
    fn issue(&mut self, agent: &Agent) -> Result<Key> {
        self.create(agent, Purpose::Individual)
    }

    fn create(&mut self, agent: &Agent, purpose: Purpose) -> Result<Key> {
        let key = agent.issue(purpose)?;
        ensure!(
            self.issued
                .insert(key.address(), hex::encode(key.script.as_bytes()))
                .is_none(),
            "repeated key"
        );
        Ok(key)
    }

    fn unspent(&self, chain: &Chain) -> Result<Vec<String>> {
        chain
            .live
            .keys()
            .map(|to| {
                self.issued
                    .get(to)
                    .cloned()
                    .context("unknown payment address")
            })
            .collect()
    }
}

/// Public handles only. Every wallet reopens its own encrypted state.
struct Account {
    agent: Agent,
    invoices: Vec<Key>,
    cash: Vec<Key>,
}

impl Account {
    fn new(store: &Store, role: &str) -> Result<Self> {
        Ok(Self {
            agent: Agent::start(store, role)?,
            invoices: vec![],
            cash: vec![],
        })
    }
    /// No previous actor, invoice handle, wallet index or private data is
    /// passed across this boundary. Check every recovered public script.
    fn resume(catalog: &Catalog, role: &str, count: usize) -> Result<Self> {
        let agent = Agent::resume(catalog.store, role)?;
        let mut invoices = Vec::with_capacity(count);
        for _ in 0..count {
            let key = agent.reopen()?;
            ensure!(
                catalog.issued.get(&key.address()) == Some(&hex::encode(key.script.as_bytes())),
                "unknown restored invoice"
            );
            invoices.push(key);
        }
        println!("new wallet process restored {count} bitcoin keys for {role}");
        Ok(Self {
            agent,
            invoices,
            cash: vec![],
        })
    }
    fn change(&mut self, catalog: &mut Catalog) -> Result<Destination> {
        let key = catalog.issue(&self.agent)?;
        let address = key.address();
        self.cash.push(key);
        Ok(address)
    }
    fn cash_balance(&self, chain: &Chain) -> Result<u64> {
        self.cash.iter().try_fold(0, |sum, key| {
            key.restore()?;
            Ok(sum
                + chain
                    .live
                    .get(&key.address())
                    .context("missing wallet change")?
                    .sats())
        })
    }
}

fn fund(catalog: &mut Catalog, senders: &mut [Account]) -> Result<(RegtestNode, Vec<Key>)> {
    let mut initial = vec![];
    let mut cancelled = Account::new(catalog.store, "cancel")?;
    for wallet in senders.iter().chain([&cancelled]) {
        initial.push(catalog.issue(&wallet.agent)?);
    }
    let addresses = initial
        .iter()
        .map(|key| Address::p2wsh(&key.script, Network::Regtest))
        .collect::<Vec<_>>();
    let node = RegtestNode::matured(Engine::Stock, catalog.store, &addresses)?;
    let mut owners = vec![];
    let mut deposits = vec![];
    for (i, (key, wallet)) in initial
        .into_iter()
        .zip(senders.iter_mut().chain([&mut cancelled]))
        .enumerate()
    {
        let coin = Coin::at(&node.block(i as u32 + 1)?.txdata[0], 0)?;
        let owner = catalog.issue(&wallet.agent)?;
        println!("signing deposit {}/{}", i + 1, SOURCES);
        deposits.push(key.deposit(coin, owner.address(), wallet.change(catalog)?)?);
        owners.push(owner);
    }
    for (i, tx) in relay::deliver(deposits)?.iter().enumerate() {
        node.broadcast_and_mine(tx, BASE + 1 + i as u32, fee(&tx.output))?;
    }
    let coin = Coin::at(&node.block(READY - 1)?.txdata[1], 0)?;
    let owner = owners.pop().context("missing cancellable deposit")?;
    let to = cancelled.change(catalog)?;
    println!("all deposits confirmed, signing independent cancellation");
    let signed = owner.sweep(coin.clone(), to)?.id;
    // The original wallet exits after signing but before broadcast. Resume
    // using only the device record, public coin and original destination.
    drop(cancelled);
    let mut cancelled = Account::resume(catalog, "cancel", 4)?;
    let [_funding, deposit, change, refund]: [Key; 4] = std::mem::take(&mut cancelled.invoices)
        .try_into()
        .map_err(|_| anyhow::anyhow!("missing cancellation keys"))?;
    ensure!(refund.address() == to);
    cancelled.cash = vec![change, refund];
    let cancel = deposit.sweep(coin.clone(), to)?.deliver()?;
    ensure!(
        signed == cancel.compute_wtxid(),
        "different signed cancellation after restart"
    );
    node.broadcast_and_mine(&cancel, READY, fee(&cancel.output))?;
    ensure!(
        !node.unspent(&coin)? && node.unspent(&Coin::at(&cancel, 0)?)?,
        "missing refund"
    );
    let returned = cancelled.cash_balance(&Chain::read(&node)?)?;
    println!(
        "independent cancellation confirmed, {returned} sats recovered including funding change"
    );
    Ok((node, owners))
}

fn role(i: usize) -> String {
    if i < PARTICIPANTS {
        format!("funder-{i}")
    } else {
        format!("receiver-{}", i - PARTICIPANTS)
    }
}

fn settle(catalog: &mut Catalog) -> Result<RegtestNode> {
    let mut senders = (0..PARTICIPANTS)
        .map(|i| Account::new(catalog.store, &role(i)))
        .collect::<Result<Vec<_>>>()?;
    let (node, owners) = fund(catalog, &mut senders)?;
    let chain = Chain::read(&node)?;
    let state = chain.deposits()?;
    let publisher = Agent::start(catalog.store, "publisher")?;
    let mut funders = vec![];
    for (owner, source) in owners.into_iter().zip(state.coins) {
        ensure!(destination(&source.output)? == owner.address());
        let agent = owner.agent;
        let reserve = catalog.create(&agent, Purpose::Joint)?.address();
        let mut transit = || Ok::<_, anyhow::Error>(catalog.issue(&agent)?.address());
        let row = Row {
            source,
            reserve,
            transit: [transit()?, transit()?, transit()?],
            service: catalog.issue(&publisher)?.address(),
        };
        funders.push((row, agent));
    }
    let receivers = (PARTICIPANTS..EXITS)
        .map(|i| Agent::start(catalog.store, &role(i)))
        .collect::<Result<Vec<_>>>()?;
    joint::clear(catalog.store, &node, &chain, funders, &receivers)?;
    for sender in &senders {
        sender.cash_balance(&chain)?;
    }
    Ok(node)
}

fn detach_settlement(node: &RegtestNode) -> Result<()> {
    node.check_rollback(SETTLED, |short| {
        let chain = Chain::read(short)?;
        let pending = chain.proposed()?;
        ensure!(
            chain.settled().is_err(),
            "proposed withdrawals were treated as final"
        );
        for reserve in &pending.carriers.coins {
            ensure!(short.unspent(reserve)?, "missing funding after rollback");
        }
        Ok(())
    })
}

fn collect(node: &RegtestNode, catalog: &mut Catalog) -> Result<()> {
    let chain = Chain::read(node)?;
    let paid = chain.settled()?;
    let mut withdrawals = BTreeMap::new();
    // Restore the two non-funders first. Both finish signing independently
    // before any funder or the publisher comes back online.
    let mut wallets = Vec::with_capacity(EXITS);
    for i in (PARTICIPANTS..EXITS).chain(0..PARTICIPANTS) {
        println!(
            "reopening withdrawal wallet {}/{}",
            wallets.len() + 1,
            EXITS
        );
        let wallet = Agent::resume(catalog.store, &role(i))?;
        wallet.redeem(&chain)?;
        wallets.push(wallet);
    }
    // Delivery batches already signed transactions. No owner needs another
    // owner's authorization, key, note opening or bitcoin input to spend.
    for (tx, script) in joint::submissions::<(Transaction, ScriptBuf)>(&wallets)? {
        ensure!(tx.input.len() == 1 && tx.output.len() == 1);
        let coin = Coin::at(&tx, 0)?;
        ensure!(
            coin.output.script_pubkey == script.to_p2wsh(),
            "collection script changed"
        );
        ensure!(
            catalog
                .issued
                .insert(destination(&coin.output)?, hex::encode(script.as_bytes()))
                .is_none()
        );
        ensure!(
            withdrawals
                .insert(tx.input[0].previous_output, tx)
                .is_none()
        );
    }
    drop(wallets);
    println!(
        "six wallets recovered two notes each, including both encrypted attachments for each new recipient"
    );
    for payout in &paid.settlement.payouts {
        let tx = withdrawals
            .remove(&payout.point)
            .context("missing independent spend")?;
        node.broadcast_and_mine(&tx, node.height()? + 1, fee(&tx.output))?;
        ensure!(node.unspent(&Coin::at(&tx, 0)?)?);
    }
    ensure!(withdrawals.is_empty());
    println!("all six withdrawals collected before publisher restart");
    let publisher = Account::resume(catalog, "publisher", PARTICIPANTS)?;
    let mut keys = publisher
        .invoices
        .into_iter()
        .map(|key| (key.address(), key))
        .collect::<BTreeMap<_, _>>();
    let mut fees = vec![];
    for (i, coin) in paid.publisher.into_iter().enumerate() {
        println!("signing publisher collection {}/{}", i + 1, PARTICIPANTS);
        let key = keys
            .remove(&destination(&coin.output)?)
            .context("publisher key missing")?;
        let cash = catalog.issue(&publisher.agent)?;
        fees.push(key.sweep(coin, cash.address())?);
    }
    for tx in relay::deliver(fees)? {
        node.broadcast_and_mine(&tx, node.height()? + 1, fee(&tx.output))?;
    }
    Ok(())
}

/// Generate and verify one complete round. Keys remain local. Successful
/// creation saves only the public transcript and live script evidence.
pub fn create(store: &Store) -> Result<StockRound> {
    let start = Instant::now();
    let mut catalog = Catalog {
        issued: BTreeMap::new(),
        store,
    };
    let node = settle(&mut catalog)?;
    detach_settlement(&node)?;
    let blocks = node.blocks(SETTLED)?;
    node.stop()?;
    let node = RegtestNode::import(Engine::Stock, &blocks)?;
    collect(&node, &mut catalog)?;
    node.check_rollback(READY + 1, |short| {
        let chain = Chain::read(short)?;
        ensure!(chain.proposed().is_err() && chain.settled().is_err());
        let opening = chain.deposits()?;
        ensure!(opening.ledger.balance() == PRINCIPAL * PARTICIPANTS as u64);
        for coin in opening.coins {
            ensure!(short.unspent(&coin)?, "missing deposit");
        }
        Ok(())
    })?;
    let chain = Chain::read(&node)?;
    let unspent_scripts = catalog.unspent(&chain)?;
    chain.verify(&node, &unspent_scripts)?;
    node.stop()?;
    println!("creation completed in {:.2?}", start.elapsed());
    Ok(StockRound {
        blocks: chain.blocks,
        unspent_scripts,
    })
}
