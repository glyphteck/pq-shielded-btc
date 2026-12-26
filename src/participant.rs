//! One wallet per process. The driver sees public funding and the completed
//! transcript. Amounts and witness material stay inside the proving wallets.
use crate::{
    Plan,
    chain::Chain,
    joint::{INVOICE_PACKET, WALLET_PACKET, packet},
    ledger::Envelope,
    payments::{Directory, Instructions, Invoice, Payments, recover},
    pqsb::{Destination, Key as LocalKey, KeyBackup, Purpose, destination},
    settlement::{Partitions, Row, deposit, sweep},
    wallet::Wallet,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{ScriptBuf, Transaction, TxOut, Wtxid, hashes::Hash as _};
use glyphteck_delivery::{
    local::{self, Session, encode},
    mix,
    recovery::{Backup, Store},
};
use glyphteck_regtest::{
    Coin,
    relay::{Outbox, Pending, Source},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    env,
    path::{Path, PathBuf},
    rc::Rc,
};
use zeroize::Zeroizing;

const WORKER: &str = "__stock-wallet";

#[derive(Serialize, Deserialize)]
enum Request {
    Issue(Purpose),
    Reopen,
    Release(Wtxid, Vec<u8>),
    Restore(Destination),
    Deposit(Coin, Destination, Destination, Plan, u64),
    Sweep(Coin, Destination),
    Register(Vec<u8>, u64),
    Load(Directory, PathBuf, u64),
    Begin(Vec<String>, Vec<Row>),
    Prove,
    Submit(Vec<u8>),
    Apply(Vec<u8>),
    Close,
    Approve(Vec<u8>),
    Publish,
    Accept(Vec<String>),
    Prepare(Coin, Transaction),
    Distribute(Coin, Transaction),
    Redeem(Vec<String>),
}
/// Public handle to one private wallet. Clones share the same use record.
#[derive(Clone)]
pub(crate) struct Agent(Rc<RefCell<Session>>);

pub(crate) struct Key {
    pub agent: Agent,
    pub script: ScriptBuf,
}

impl Key {
    pub fn address(&self) -> Destination {
        self.script.wscript_hash().to_byte_array()
    }
    pub fn restore(&self) -> Result<()> {
        let script: ScriptBuf = self.agent.ask(Request::Restore(self.address()))?;
        ensure!(script == self.script, "wrong restored invoice");
        Ok(())
    }
    pub fn deposit(
        self,
        coin: Coin,
        owner: Destination,
        change: Destination,
        plan: &Plan,
        sats: u64,
    ) -> Result<Pending<Agent>> {
        ensure!(self.address() == destination(&coin.output)?);
        let id = self
            .agent
            .ask(Request::Deposit(coin, owner, change, plan.clone(), sats))?;
        Ok(Pending::new(self.agent, id))
    }
    pub fn sweep(self, coin: Coin, to: Destination) -> Result<Pending<Agent>> {
        ensure!(self.address() == destination(&coin.output)?);
        let id = self.agent.ask(Request::Sweep(coin, to))?;
        Ok(Pending::new(self.agent, id))
    }
}

impl Source for Agent {
    fn submit(&self, id: Wtxid, route: Vec<u8>) -> Result<()> {
        self.ask(Request::Release(id, route))
    }
}

impl Agent {
    pub fn start(store: &Store, role: &str) -> Result<Self> {
        Self::open(store.participant(role)?)
    }
    pub fn resume(store: &Store, role: &str) -> Result<Self> {
        Self::open(store.returning(role)?)
    }
    fn open(directory: std::path::PathBuf) -> Result<Self> {
        Ok(Self(Rc::new(RefCell::new(Session::wallet(
            WORKER, &directory,
        )?))))
    }
    fn ask<T: DeserializeOwned>(&self, request: Request) -> Result<T> {
        self.0.borrow_mut().ask(&request)
    }
    pub fn issue(&self, purpose: Purpose) -> Result<Key> {
        Ok(Key {
            agent: self.clone(),
            script: self.ask(Request::Issue(purpose))?,
        })
    }
    pub fn reopen(&self) -> Result<Key> {
        Ok(Key {
            agent: self.clone(),
            script: self.ask(Request::Reopen)?,
        })
    }

    pub fn register(&self, address: Vec<u8>, deposit: u64) -> Result<()> {
        self.ask(Request::Register(address, deposit))
    }
    pub fn load(&self, directory: &Directory, path: &Path, deposit: u64) -> Result<()> {
        self.ask(Request::Load(
            directory.clone(),
            path.to_path_buf(),
            deposit,
        ))
    }
    pub fn begin(&self, chain: &Chain, rows: &[Row]) -> Result<()> {
        self.ask(Request::Begin(chain.blocks.clone(), rows.to_vec()))
    }
    pub fn prove(&self) -> Result<bool> {
        self.ask(Request::Prove)
    }
    pub fn submit_packet(&self, address: Vec<u8>) -> Result<()> {
        self.ask(Request::Submit(address))
    }
    pub fn apply(&self, env: &Envelope) -> Result<()> {
        self.ask(Request::Apply(env.encode()?))
    }
    pub fn close(&self) -> Result<()> {
        self.ask(Request::Close)
    }
    pub fn approve(&self, bytes: &[u8]) -> Result<()> {
        self.ask(Request::Approve(bytes.to_vec()))
    }
    pub fn publish(&self) -> Result<Vec<Pending<Self>>> {
        let ids: Vec<Wtxid> = self.ask(Request::Publish)?;
        Ok(ids
            .into_iter()
            .map(|id| Pending::new(self.clone(), id))
            .collect())
    }
    pub fn accept(&self, chain: &Chain) -> Result<()> {
        self.ask(Request::Accept(chain.blocks.clone()))
    }
    pub fn redeem(&self, chain: &Chain) -> Result<()> {
        self.ask(Request::Redeem(chain.blocks.clone()))
    }
    pub fn prepare(&self, coin: &Coin, tx: &Transaction) -> Result<Option<u32>> {
        self.ask(Request::Prepare(coin.clone(), tx.clone()))
    }
    pub fn distribute(&self, coin: &Coin, tx: Transaction) -> Result<Transaction> {
        self.ask(Request::Distribute(coin.clone(), tx))
    }
}

struct Round {
    payments: Payments,
    deposits: Chain,
    approved: Option<Partitions>,
    principal: Option<Coin>,
    distribution: Option<Vec<TxOut>>,
    draft: Option<Transaction>,
}

impl Round {
    fn check(&self, coin: &Coin, tx: &Transaction) -> Result<()> {
        ensure!(
            self.principal.as_ref() == Some(coin) && self.distribution.as_ref() == Some(&tx.output),
            "unapproved bitcoin settlement"
        );
        Ok(())
    }
}
struct Owner {
    store: Store,
    outbox: Outbox,
    pending: Option<Vec<u8>>,
    seed: Backup,
    keys: BTreeMap<Destination, KeyBackup>,
    round: Option<Round>,
    instructions: Option<Instructions>,
}

impl Owner {
    fn wallet(&self) -> Result<Wallet> {
        let raw = self.seed.reopen()?.recover()?;
        Ok(Wallet::restore(Zeroizing::new(raw.as_slice().try_into()?)))
    }

    fn key(&self, to: Destination) -> Result<LocalKey> {
        let backup = self.keys.get(&to).context("another wallet's key")?;
        let key = LocalKey::restore(backup.clone())?;
        ensure!(key.address() == to);
        Ok(key)
    }

    fn begin(&mut self, blocks: Vec<String>, rows: Vec<Row>) -> Result<()> {
        ensure!(self.round.is_none(), "payment already in progress");
        let instructions = self.instructions.take().context("no wallet instructions")?;
        let deposits = Chain::from_blocks(Chain::decode(&blocks)?, instructions.terms)?;
        let mut position = None;
        for (i, row) in rows.iter().enumerate() {
            if self.keys.contains_key(&destination(&row.source.output)?) {
                ensure!(
                    position.is_none()
                        && self.keys.contains_key(&row.reserve)
                        && row.transit.iter().all(|key| self.keys.contains_key(key)),
                    "wrong funding route"
                );
                position = Some(i);
            }
        }
        ensure!(deposits.blocks.len() == instructions.terms.ready() as usize);
        let payments = Payments::begin(
            deposits.deposits()?,
            rows,
            instructions,
            &self.wallet()?,
            position,
        )?;
        self.round = Some(Round {
            payments,
            deposits,
            approved: None,
            principal: None,
            distribution: None,
            draft: None,
        });
        Ok(())
    }

    fn publish(&mut self) -> Result<Vec<Wtxid>> {
        let round = self.round.as_ref().context("no round")?;
        let i = round.payments.contribution.context("not a funder")?;
        let row = &round.payments.rows[i];
        let parts = round.approved.as_ref().context("no approved transcript")?;
        ensure!(round.principal.is_none(), "already published");
        let source = self.key(destination(&row.source.output)?)?;
        let transit = row
            .transit
            .iter()
            .map(|to| self.key(*to))
            .collect::<Result<_>>()?;
        let txs = row.sign(parts, i, source, transit)?;
        self.active()?.principal = Some(Coin::at(&txs[0], 0)?);
        txs.into_iter().map(|tx| self.outbox.hold(tx)).collect()
    }

    fn active(&mut self) -> Result<&mut Round> {
        self.round.as_mut().context("no active round")
    }

    fn accept(&mut self, blocks: Vec<String>) -> Result<()> {
        let round = self.active()?;
        let confirmed = Chain::from_blocks(Chain::decode(&blocks)?, round.deposits.terms)?;
        ensure!(confirmed.blocks.len() == confirmed.terms.published() as usize);
        let proposal = confirmed.proposed()?;
        let index = round.payments.contribution.context("no funding")?;
        ensure!(
            proposal.carriers.rows == round.payments.rows
                && proposal.carriers.parts.bytes()
                    == round.approved.as_ref().context("not approved")?.bytes()
                && proposal.carriers.coins.get(index) == round.principal.as_ref()
                && round.distribution.is_none(),
            "published payment differs from signed proposal"
        );
        round.distribution = Some(proposal.outputs);
        Ok(())
    }
    fn register_key(&mut self, key: LocalKey) -> Result<Vec<u8>> {
        let result = encode(&key.script)?;
        ensure!(self.keys.insert(key.address(), key.backup()).is_none());
        Ok(result)
    }

    fn process(&mut self, request: Request) -> Result<Vec<u8>> {
        match request {
            Request::Issue(purpose) => {
                let key =
                    LocalKey::issue(&self.store, &format!("coin-{}", self.keys.len()), purpose)?;
                self.register_key(key)
            }
            Request::Reopen => {
                let saved = self.store.existing(&format!("coin-{}", self.keys.len()))?;
                self.register_key(LocalKey::restore(saved)?)
            }
            Request::Release(id, route) => encode(&self.outbox.release(id, &route)?),
            Request::Restore(to) => encode(&self.key(to)?.script),

            Request::Deposit(coin, to, change, plan, sats) => {
                let terms = plan.terms()?;
                if let Some(instructions) = &self.instructions {
                    ensure!(
                        instructions.terms == terms && instructions.deposit() == sats,
                        "wrong funding terms"
                    );
                } else {
                    ensure!(plan.refunds.contains(&sats), "unscheduled refund");
                }
                ensure!(
                    self.round.is_none()
                        && self.keys.contains_key(&to)
                        && self.keys.contains_key(&change)
                );
                ensure!(to != change && ![to, change].contains(&destination(&coin.output)?));
                let request = encode(&(&coin, to, change, plan, sats))?;
                let note = self.seed.reopen()?.remember("deposit", &request, || {
                    Envelope::Deposit(self.wallet()?.deposit(sats)?).encode()
                })?;
                let outputs = deposit(terms, &coin, &Envelope::decode(&note)?, to, change)?;
                let tx = self.key(destination(&coin.output)?)?.sign(&coin, outputs)?;
                encode(&self.outbox.hold(tx)?)
            }
            Request::Sweep(coin, to) => {
                ensure!(
                    self.round.is_none()
                        && self.keys.contains_key(&to)
                        && to != destination(&coin.output)?,
                    "expected an independent collection"
                );
                let key = self.key(destination(&coin.output)?)?;
                let tx = key.sign(&coin, sweep(&coin, to)?)?;
                encode(&self.outbox.hold(tx)?)
            }
            Request::Register(address, deposit) => {
                let invoice = Invoice::from_wallet(&self.wallet()?, deposit);
                mix::submit(&address, &packet(&invoice, INVOICE_PACKET)?)?;
                encode(&())
            }
            Request::Load(directory, path, deposit) => {
                ensure!(
                    self.instructions.is_none() && self.round.is_none(),
                    "already scheduled"
                );
                let instructions = Instructions::load(directory, &path, &self.wallet()?, deposit)?;
                instructions.remember(&self.seed)?;
                self.instructions = Some(instructions);
                encode(&())
            }
            Request::Begin(blocks, rows) => {
                self.begin(blocks, rows)?;
                encode(&())
            }
            Request::Prove | Request::Close => {
                let wallet = self.wallet()?;
                let round = self.round.as_mut().context("no active round")?;
                ensure!(self.pending.is_none(), "outstanding submission");
                if matches!(request, Request::Close) {
                    self.pending = Some(round.payments.close(&wallet, &self.seed, &self.store)?);
                    encode(&())
                } else {
                    self.pending = round.payments.prove(&wallet, &self.seed)?;
                    encode(&self.pending.is_some())
                }
            }
            Request::Submit(address) => {
                let frame = self.pending.take().context("no prepared packet")?;
                mix::submit(&address, &frame)?;
                encode(&())
            }
            Request::Apply(raw) => {
                self.active()?.payments.apply(Envelope::decode(&raw)?)?;
                encode(&())
            }
            Request::Approve(raw) => {
                let round = self.active()?;
                ensure!(round.approved.is_none(), "already approved");
                let parts = Partitions::new(round.deposits.terms, raw)?;
                round.payments.approve(&round.deposits, &parts)?;
                round.approved = Some(parts);
                encode(&())
            }
            Request::Publish => encode(&self.publish()?),
            Request::Accept(blocks) => {
                self.accept(blocks)?;
                encode(&())
            }
            Request::Prepare(coin, mut tx) => {
                let key = self.key(destination(&coin.output)?)?;
                let round = self.active()?;
                round.check(&coin, &tx)?;
                let seq = key.prepare(&coin, &tx)?;
                round.draft = seq.map(|n| {
                    tx.input[0].sequence = bitcoin::Sequence(n);
                    tx
                });
                encode(&seq)
            }
            Request::Distribute(coin, mut tx) => {
                let round = self.active()?;
                round.check(&coin, &tx)?;
                ensure!(round.draft.as_ref() == Some(&tx), "no such prepared draft");
                let key = self.key(destination(&coin.output)?)?;
                let witness = key.contribute(&coin, &tx)?;
                tx.input[0].witness = witness;
                encode(&tx)
            }
            Request::Redeem(blocks) => {
                ensure!(self.round.is_none(), "reopen the wallet from its backup");
                ensure!(self.pending.is_none(), "outstanding submission");
                let withdrawal = LocalKey::restore(self.store.existing("withdrawal")?)?;
                let coin = recover(
                    &Chain::confirmed(&blocks)?,
                    &self.wallet()?,
                    &self.seed,
                    withdrawal.address(),
                )?;
                let cash = LocalKey::issue(&self.store, "collection", Purpose::Individual)?;
                let tx = withdrawal.sign(&coin, sweep(&coin, cash.address())?)?;
                // Keep the complete independent spend inside the wallet until delivery.
                // Returning its id here would identify the wallet's payout to the driver.
                self.pending = Some(packet(&(tx, cash.script), WALLET_PACKET)?);
                encode(&())
            }
        }
    }
}

pub fn dispatch() -> Result<bool> {
    if env::args_os()
        .skip(1)
        .ne([std::ffi::OsString::from(WORKER)])
    {
        return Ok(false);
    }
    let store = Store::current_participant()?;
    let mut owner = Owner {
        seed: store.record("seed", || {
            Ok(Zeroizing::new(Wallet::new().backup().to_vec()))
        })?,
        store,
        outbox: Outbox::default(),
        pending: None,
        keys: BTreeMap::new(),
        round: None,
        instructions: None,
    };
    local::serve(|request| owner.process(request))?;
    Ok(true)
}
