//! A bounded round of shielded notes, settled once on ordinary Bitcoin Core.
use crate::{
    chain::{Chain, Receipt},
    joint,
    participant::{Agent, Key},
    plan::{Plan, Terms},
    pqsb::{Destination, Purpose, destination, fee, verify_inputs},
    settlement::Row,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Address, Network, Transaction};
use glyphteck_delivery::recovery::Store;
use glyphteck_regtest::{Coin, Engine, RegtestNode, relay};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, num::NonZeroU32, path::Path, time::Instant};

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
        Ok(self.verified()?.0)
    }

    /// Validate the round once and retain the public ledger for local scans.
    /// No scanner or wallet secrets go to the node.
    pub fn verified(&self) -> Result<(Receipt, crate::ledger::Ledger)> {
        let blocks = Chain::decode(&self.blocks)?;
        let terms = Terms::from_blocks(&blocks)?;
        ensure!(
            (terms.settled() as usize + 1..=terms.max_height() as usize)
                .contains(&self.blocks.len()),
            "unexpected block count"
        );
        let node = RegtestNode::import(Engine::Stock, &self.blocks)?;
        // Import submitted every block to a fresh, disconnected node.
        // Reuse the decoded blocks. The reader checks both Merkle roots,
        // the header links, Core's selected tip and each live outpoint.
        let chain = Chain::from_blocks(blocks, terms)?;
        ensure!(chain.blocks == self.blocks, "noncanonical block encoding");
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

fn fund(
    catalog: &mut Catalog,
    senders: &mut [Account],
    plan: &Plan,
) -> Result<(RegtestNode, Vec<Key>)> {
    let terms = plan.terms()?;
    let mut cancelled = (0..terms.refunds)
        .map(|i| Account::new(catalog.store, &format!("refund-{i}")))
        .collect::<Result<Vec<_>>>()?;
    let initial = senders
        .iter()
        .chain(&cancelled)
        .map(|wallet| catalog.issue(&wallet.agent))
        .collect::<Result<Vec<_>>>()?;
    let addresses = initial
        .iter()
        .map(|key| Address::p2wsh(&key.script, Network::Regtest))
        .collect::<Vec<_>>();
    let node = RegtestNode::matured(Engine::Stock, catalog.store, &addresses)?;
    let mut owners = vec![];
    let mut deposits = vec![];
    let amounts = plan.wallets[..terms.funders]
        .iter()
        .map(|w| w.deposit_sats)
        .chain(plan.refunds.iter().copied());
    for (i, ((key, wallet), sats)) in initial
        .into_iter()
        .zip(senders.iter_mut().chain(&mut cancelled))
        .zip(amounts)
        .enumerate()
    {
        let coin = Coin::at(&node.block(i as u32 + 1)?.txdata[0], 0)?;
        let owner = catalog.issue(&wallet.agent)?;
        println!("signing deposit {}/{}", i + 1, terms.sources());
        deposits.push(key.deposit(coin, owner.address(), wallet.change(catalog)?, plan, sats)?);
        owners.push(owner);
    }
    for (i, tx) in relay::deliver(deposits)?.iter().enumerate() {
        node.broadcast_and_mine(tx, terms.base() + 1 + i as u32, fee(&tx.output))?;
    }
    for (i, (owner, mut wallet)) in owners.drain(terms.funders..).zip(cancelled).enumerate() {
        let height = terms.base() + 1 + (terms.funders + i) as u32;
        let coin = Coin::at(&node.block(height)?.txdata[1], 0)?;
        let to = wallet.change(catalog)?;
        let signed = owner.sweep(coin.clone(), to)?.id;
        // Exit before broadcast. Only the durable one-time decision may
        // authorize the identical refund when the wallet returns.
        drop(wallet);
        let mut restored = Account::resume(catalog, &format!("refund-{i}"), 4)?;
        let [_funding, deposit, change, refund]: [Key; 4] = std::mem::take(&mut restored.invoices)
            .try_into()
            .map_err(|_| anyhow::anyhow!("missing cancellation keys"))?;
        ensure!(refund.address() == to);
        restored.cash = vec![change, refund];
        let cancel = deposit.sweep(coin.clone(), to)?.deliver()?;
        ensure!(
            signed == cancel.compute_wtxid(),
            "different signed cancellation after restart"
        );
        node.broadcast_and_mine(
            &cancel,
            terms.base() + 1 + (terms.sources() + i) as u32,
            fee(&cancel.output),
        )?;
        ensure!(
            !node.unspent(&coin)? && node.unspent(&Coin::at(&cancel, 0)?)?,
            "missing refund"
        );
        let returned = restored.cash_balance(&Chain::read(&node, terms)?)?;
        println!(
            "independent cancellation confirmed, {returned} sats recovered including funding change"
        );
    }
    Ok((node, owners))
}

fn prepare_settlement(
    catalog: &mut Catalog,
    plan: &Plan,
    directory: &Path,
    max_new_drafts: NonZeroU32,
) -> Result<(RegtestNode, usize)> {
    let terms = plan.terms()?;
    let mut accounts = (0..plan.wallets.len())
        .map(|i| Account::new(catalog.store, &format!("wallet-{i}")))
        .collect::<Result<Vec<_>>>()?;
    let agents = accounts.iter().map(|w| w.agent.clone()).collect::<Vec<_>>();
    joint::register(plan, directory, &agents)?;
    let senders = &mut accounts[..terms.funders];
    let (node, owners) = fund(catalog, senders, plan)?;
    let chain = Chain::read(&node, terms)?;
    let state = chain.deposits()?;
    let publisher = plan
        .publisher
        .paid()
        .then(|| Agent::start(catalog.store, "publisher"))
        .transpose()?;
    let mut funders = vec![];
    for (owner, source) in owners.into_iter().zip(state.coins) {
        ensure!(destination(&source.output)? == owner.address());
        let agent = owner.agent;
        let row = Row {
            source,
            reserve: catalog.create(&agent, Purpose::Joint)?.address(),
            service: publisher
                .as_ref()
                .map(|p| catalog.issue(p).map(|k| k.address()))
                .transpose()?,
        };
        funders.push((row, agent));
    }
    for sender in senders {
        sender.cash_balance(&chain)?;
    }
    let holder = joint::clear(
        catalog.store,
        &node,
        &crate::index::FundingProof::regtest(&chain)?,
        funders,
        &agents,
        plan,
        max_new_drafts,
    )?;
    // No publication has been broadcast. Drop all signing sessions and
    // exercise recovery from one independent holder on a fresh node.
    ensure!(
        node.height()? == terms.ready(),
        "unexpected publication before handoff"
    );
    node.stop()?;
    Ok((RegtestNode::import(Engine::Stock, &chain.blocks)?, holder))
}

/// Reopen one wallet using its own live record and the current public history.
/// No transaction or signing handle crosses the restart boundary.
fn settle(node: &RegtestNode, store: &Store, terms: Terms, holder: usize) -> Result<()> {
    let active = Chain::read(node, terms)?;
    let wallet = Agent::resume(store, &format!("wallet-{holder}"))?;
    let (parents, signed) = wallet.relay_settlement(&active)?;
    ensure!(
        parents.len() + active.publication_prefix()?.len() == terms.publications(),
        "incomplete settlement package"
    );
    if !parents.is_empty() {
        for tx in relay::deliver(parents)? {
            let height = node.height()? + 1;
            node.broadcast_and_mine(&tx, height, terms.publication_fee(height, &tx)?)?;
        }
    }
    let proposal = Chain::read(node, terms)?.proposed()?;
    let tx = signed.deliver()?;
    let cost = verify_inputs(
        &proposal.carriers.coins,
        &tx,
        &proposal.outputs,
        Purpose::Joint,
    )?;
    node.broadcast_and_mine(&tx, terms.settled(), cost)?;
    println!(
        "joint settlement confirmed   {} inputs   {} withdrawals   {} vB   {cost} miner sats",
        tx.input.len(),
        terms.exits,
        tx.vsize()
    );
    Ok(())
}

fn detach_settlement(node: &RegtestNode, terms: Terms) -> Result<()> {
    node.check_rollback(terms.settled(), |short| {
        let chain = Chain::read(short, terms)?;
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

pub(crate) fn pending_collections(node: &RegtestNode, txs: &[Transaction]) -> Result<()> {
    let mut points = Vec::with_capacity(txs.len());
    for tx in txs {
        ensure!(
            tx.input.len() == 1 && tx.output.len() == 1,
            "expected an independent collection"
        );
        points.push(tx.input[0].previous_output);
    }
    let snapshot = node.pending_spends(&points)?;
    for tx in txs {
        ensure!(snapshot.contains(tx)?, "missing signed collection");
    }
    Ok(())
}

/// The wallets have already signed separately. A miner can collect these
/// transactions in one block without learning an order from separate heights.
pub(crate) fn mine_collections(node: &RegtestNode, txs: &[Transaction]) -> Result<()> {
    ensure!(!txs.is_empty(), "missing collections");
    let mut expected = BTreeMap::new();
    for tx in txs {
        ensure!(
            expected.insert(tx.compute_txid(), tx).is_none(),
            "duplicate collection"
        );
        node.admit(tx, fee(&tx.output))?;
    }
    pending_collections(node, txs)?;
    node.mine_empty(1)?;
    for tx in node.block(node.height()?)?.txdata.iter().skip(1) {
        ensure!(
            expected.remove(&tx.compute_txid()) == Some(tx),
            "different mined collection"
        );
        ensure!(node.unspent(&Coin::at(tx, 0)?)?, "missing collected output");
    }
    ensure!(expected.is_empty(), "incomplete collection block");
    Ok(())
}

fn collect(node: &RegtestNode, catalog: &mut Catalog, plan: &Plan) -> Result<()> {
    let terms = plan.terms()?;
    let chain = Chain::read(node, terms)?;
    let paid = chain.settled()?;
    let mut withdrawals = BTreeMap::new();
    // A recipient can collect before any funder or publisher returns.
    let mut wallets = Vec::with_capacity(plan.wallets.len());
    for i in (terms.funders..plan.wallets.len()).chain(0..terms.funders) {
        println!(
            "reopening withdrawal wallet {}/{}",
            wallets.len() + 1,
            plan.wallets.len()
        );
        wallets.push(Agent::resume(catalog.store, &format!("wallet-{i}"))?);
    }
    Agent::redeem(catalog.store, &wallets, &chain)?;
    // Delivery batches already signed transactions. No owner needs another
    // owner's authorization, key, note opening or bitcoin input to spend.
    let slots = joint::withdrawal_slots(terms, &paid.transcript.windows)?;
    let packets = joint::submissions::<joint::Collection>(&wallets, slots)?;
    for collection in joint::real_submissions(packets, terms.exits)? {
        let (tx, script) = collection.read()?;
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
    println!("all wallets recovered their claimed notes and attachments");
    let spends = paid
        .settlement
        .payouts
        .iter()
        .map(|payout| {
            withdrawals
                .remove(&payout.point)
                .context("missing independent spend")
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(withdrawals.is_empty());
    mine_collections(node, &spends)?;
    if paid.publisher.is_empty() {
        return Ok(());
    }
    println!("all withdrawals collected before publisher restart");
    let publisher = Account::resume(catalog, "publisher", terms.funders)?;
    let mut keys = publisher
        .invoices
        .into_iter()
        .map(|key| (key.address(), key))
        .collect::<BTreeMap<_, _>>();
    let mut fees = vec![];
    for (i, coin) in paid.publisher.into_iter().enumerate() {
        println!("signing publisher collection {}/{}", i + 1, terms.funders);
        let key = keys
            .remove(&destination(&coin.output)?)
            .context("publisher key missing")?;
        let cash = catalog.issue(&publisher.agent)?;
        fees.push(key.sweep(coin, cash.address())?);
    }
    mine_collections(node, &relay::deliver(fees)?)
}

/// Generate and verify one complete round. Keys remain local. Successful
/// creation saves only the public transcript and live script evidence.
pub fn create(
    store: &Store,
    directory: impl AsRef<Path>,
    max_new_drafts: NonZeroU32,
) -> Result<StockRound> {
    let directory = directory.as_ref().canonicalize()?;
    let plan = Plan::read(&directory)?;
    let terms = plan.terms()?;
    store.remember(
        "plan",
        &glyphteck_delivery::local::encode(&plan)?,
        || Ok(()),
    )?;
    let start = Instant::now();
    let mut catalog = Catalog {
        issued: BTreeMap::new(),
        store,
    };
    let (node, holder) = prepare_settlement(&mut catalog, &plan, &directory, max_new_drafts)?;
    settle(&node, store, terms, holder)?;
    detach_settlement(&node, terms)?;
    let blocks = node.blocks(terms.settled())?;
    node.stop()?;
    let node = RegtestNode::import(Engine::Stock, &blocks)?;
    collect(&node, &mut catalog, &plan)?;
    node.check_rollback(terms.ready() + 1, |short| {
        let chain = Chain::read(short, terms)?;
        ensure!(chain.proposed().is_err() && chain.settled().is_err());
        let opening = chain.deposits()?;
        ensure!(
            opening.ledger.balance() == plan.wallets.iter().map(|w| w.deposit_sats).sum::<u64>()
        );
        for coin in opening.coins {
            ensure!(short.unspent(&coin)?, "missing deposit");
        }
        Ok(())
    })?;
    let chain = Chain::read(&node, terms)?;
    let unspent_scripts = catalog.unspent(&chain)?;
    chain.verify(&node, &unspent_scripts)?;
    node.stop()?;
    println!("creation completed in {:.2?}", start.elapsed());
    Ok(StockRound {
        blocks: chain.blocks,
        unspent_scripts,
    })
}
