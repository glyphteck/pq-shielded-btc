//! One wallet per process. The driver sees public funding and the completed
//! transcript. Amounts and witness material stay inside the proving wallets.
use crate::{
    Plan,
    chain::Chain,
    clearing::PaymentWindow,
    exit::{
        Authorization, Distribution, Evidence, PendingSettlement, Review, Share, recover_settlement,
    },
    index::FundingProof,
    joint::{Collection, Frame, INVOICE_PACKET, covered, take_frame},
    ledger::{Envelope, Payout},
    payments::{Directory, Instructions, Payments, recover},
    pqsb::{Destination, Key as LocalKey, KeyBackup, Purpose, destination},
    settlement::{Publication, Row, deposit, distribution, read_publication, sweep},
    wallet::Wallet,
    witness::WitnessPlan,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{ScriptBuf, Transaction, Wtxid, hashes::Hash as _};
use glyphteck_delivery::{
    local::{self, Session, encode, packet},
    mix,
    recovery::{Backup, Reservation, Store},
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
    num::NonZeroU32,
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
    Invoice(Destination),
    Reclaim(crate::index::Checkpoint, Coin, ScriptBuf, NonZeroU32),
    Export,
    Contribution(bitcoin::Network),
    Probe(Box<crate::index::Index>, u32),
    Select(u32, [u8; 32]),
    Prepared,
    AuthorizePrepared(Box<crate::index::Index>, [u8; 32]),
    RestorePackage(Box<crate::index::Index>, Evidence),
    Pending(Box<crate::index::Index>, crate::index::Checkpoint, usize),
    Payouts(
        Box<crate::index::Index>,
        crate::index::Checkpoint,
        bitcoin::Txid,
    ),
    Collect(
        Box<crate::index::Index>,
        crate::index::Checkpoint,
        crate::signet::Sweep,
    ),
    Sweep(Coin, Destination),
    Register(Vec<u8>, u64),
    Load(Directory, PathBuf, u64),
    Count(usize, Vec<u8>),
    Begin(Box<FundingProof>, Vec<Row>),
    Reserve,
    PlanPayment,
    PlanClose,
    Prove,
    Submit(Vec<u8>),
    Apply(Vec<u8>),
    Close,
    Approve(Vec<u8>),
    Publish,
    Review(Vec<Transaction>),
    Prepare(Coin, Transaction),
    Stage(Coin, Transaction),
    Authorize([u8; 32]),
    RetainSettlement(Transaction),
    RelaySettlement(Vec<String>),
    Redeem(Vec<String>),
    Offline(crate::channel::Task),
    Inbox(crate::inbox::Task),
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
    pub(crate) fn offline<T: DeserializeOwned>(&self, task: crate::channel::Task) -> Result<T> {
        self.ask(Request::Offline(task))
    }
    pub(crate) fn inbox<T: DeserializeOwned>(&self, task: crate::inbox::Task) -> Result<T> {
        self.ask(Request::Inbox(task))
    }
    pub fn reclaim(
        &self,
        tip: crate::index::Checkpoint,
        coin: Coin,
        to: ScriptBuf,
        max_new_drafts: NonZeroU32,
    ) -> Result<Vec<Transaction>> {
        self.ask(Request::Reclaim(tip, coin, to, max_new_drafts))
    }

    pub fn invoice(&self, to: Destination) -> Result<(bitcoin::TxOut, Vec<u8>)> {
        self.ask(Request::Invoice(to))
    }

    pub fn export(&self) -> Result<crate::exit::PendingSettlement> {
        self.ask(Request::Export)
    }

    pub fn contribution(&self, network: bitcoin::Network) -> Result<Share> {
        self.ask(Request::Contribution(network))
    }
    pub fn probe(&self, index: crate::index::Index, number: u32) -> Result<crate::signet::Probe> {
        self.ask(Request::Probe(Box::new(index), number))
    }
    pub fn select(&self, number: u32, agreement: [u8; 32]) -> Result<()> {
        self.ask(Request::Select(number, agreement))
    }
    pub fn prepared(&self) -> Result<crate::signet::Prepared> {
        self.ask(Request::Prepared)
    }
    pub fn authorize_prepared(
        &self,
        index: crate::index::Index,
        agreement: [u8; 32],
    ) -> Result<()> {
        self.ask(Request::AuthorizePrepared(Box::new(index), agreement))
    }

    pub fn restore_package(
        &self,
        index: crate::index::Index,
        evidence: Evidence,
    ) -> Result<PendingSettlement> {
        self.ask(Request::RestorePackage(Box::new(index), evidence))
    }

    pub fn pending(
        &self,
        index: crate::index::Index,
        tip: crate::index::Checkpoint,
        through: usize,
    ) -> Result<crate::PendingReview> {
        self.ask(Request::Pending(Box::new(index), tip, through))
    }

    pub fn payouts(
        &self,
        index: crate::index::Index,
        tip: crate::index::Checkpoint,
        id: bitcoin::Txid,
    ) -> Result<crate::signet::PayoutInventory> {
        self.ask(Request::Payouts(Box::new(index), tip, id))
    }

    pub fn collect(
        &self,
        index: crate::index::Index,
        tip: crate::index::Checkpoint,
        request: crate::signet::Sweep,
    ) -> Result<Transaction> {
        self.ask(Request::Collect(Box::new(index), tip, request))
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
    pub fn begin(&self, funding: &FundingProof, rows: &[Row]) -> Result<()> {
        self.ask(Request::Begin(Box::new(funding.clone()), rows.to_vec()))
    }
    pub fn count(&self, step: usize, address: Vec<u8>) -> Result<()> {
        self.ask(Request::Count(step, address))
    }
    fn prepare_group(store: &Store, agents: &[Agent], request: Request) -> Result<()> {
        for wallet in agents {
            wallet.ask::<()>(Request::Reserve)?;
        }
        for wallet in agents {
            wallet.0.borrow_mut().send(&request)?;
        }
        store.wait_for_group()?;
        for wallet in agents {
            wallet.0.borrow_mut().receive::<()>()?;
        }
        Ok(())
    }
    pub fn prove(store: &Store, agents: &[Agent]) -> Result<()> {
        Self::prepare_group(store, agents, Request::PlanPayment)?;
        Self::prepare_group(store, agents, Request::Prove)
    }
    pub fn submit_packet(&self, address: Vec<u8>) -> Result<()> {
        self.ask(Request::Submit(address))
    }
    pub fn apply(&self, env: &PaymentWindow) -> Result<()> {
        self.ask(Request::Apply(env.encode()?))
    }
    pub fn close(store: &Store, agents: &[Agent]) -> Result<()> {
        Self::prepare_group(store, agents, Request::PlanClose)?;
        Self::prepare_group(store, agents, Request::Close)
    }
    pub fn approve(&self, bytes: &[u8]) -> Result<()> {
        self.ask(Request::Approve(bytes.to_vec()))
    }
    pub fn publish(&self) -> Result<Pending<Self>> {
        Ok(Pending::new(self.clone(), self.ask(Request::Publish)?))
    }
    pub fn review(&self, txs: &[Transaction]) -> Result<()> {
        self.ask(Request::Review(txs.to_vec()))
    }
    pub fn retain_settlement(&self, tx: &Transaction) -> Result<()> {
        let id: Wtxid = self.ask(Request::RetainSettlement(tx.clone()))?;
        ensure!(id == tx.compute_wtxid(), "wrong saved settlement");
        Ok(())
    }
    pub fn relay_settlement(self, chain: &Chain) -> Result<(Vec<Pending<Self>>, Pending<Self>)> {
        let (parents, id): (Vec<Wtxid>, Wtxid) =
            self.ask(Request::RelaySettlement(chain.blocks.clone()))?;
        let pending = parents
            .into_iter()
            .map(|id| Pending::new(self.clone(), id))
            .collect();
        Ok((pending, Pending::new(self, id)))
    }
    pub fn redeem(store: &Store, agents: &[Agent], chain: &Chain) -> Result<()> {
        Self::prepare_group(store, agents, Request::Redeem(chain.blocks.clone()))
    }
    pub fn prepare(&self, coin: &Coin, tx: &Transaction) -> Result<Option<u32>> {
        self.ask(Request::Prepare(coin.clone(), tx.clone()))
    }
    pub fn stage(&self, coin: &Coin, tx: &Transaction) -> Result<[u8; 32]> {
        self.ask(Request::Stage(coin.clone(), tx.clone()))
    }
    pub fn authorize(&self, agreement: [u8; 32]) -> Result<()> {
        self.ask(Request::Authorize(agreement))
    }
}

struct Approval {
    parts: WitnessPlan,
    payees: Vec<Payout>,
}

/// Keep the validated public script and encrypted record handle with
/// this reserve. Unsigned retries need not re-import the same key.
struct Reserve {
    coin: Coin,
    key: LocalKey,
}

struct Round {
    payments: Payments,
    funding: Box<FundingProof>,
    fully_funded_at: u32,
    approved: Option<Approval>,
    principal: Option<Reserve>,
    publication: Option<Distribution>,
    draft: Option<Transaction>,
}

impl Round {
    fn age(&self) -> Result<u32> {
        let height = match self.funding.network {
            bitcoin::Network::Signet => crate::signet::observed_height(&self.funding)?,
            // This isolated runner keeps the chain fixed during payment.
            bitcoin::Network::Regtest => self.funding.checkpoint.height,
            _ => anyhow::bail!("unknown payment network"),
        };
        height
            .checked_sub(self.fully_funded_at)
            .context("incomplete funding")
    }

    fn review(&self, carriers: Publication, txs: Vec<Transaction>) -> Result<Distribution> {
        let approved = self.approved.as_ref().context("not approved")?;
        ensure!(
            carriers.rows == self.payments.rows && carriers.parts.bytes() == approved.parts.bytes(),
            "publication differs from approved proposal"
        );
        if let Some(index) = self.payments.contribution {
            let coin = carriers.coins.get(index).context("missing reserve")?;
            ensure!(
                self.principal.as_ref().map(|p| &p.coin) == Some(coin),
                "wrong reserve"
            );
        }
        Ok(Distribution {
            outputs: distribution(&carriers.parts, &carriers.coins, &approved.payees)?,
            coins: carriers.coins,
            publication: txs,
        })
    }

    fn check(&self, coin: &Coin, tx: &Transaction) -> Result<&Reserve> {
        let reserve = self.principal.as_ref().context("missing reserve")?;
        ensure!(
            &reserve.coin == coin
                && self
                    .publication
                    .as_ref()
                    .is_some_and(|r| r.outputs == tx.output),
            "unapproved bitcoin settlement"
        );
        Ok(reserve)
    }
}
struct Owner {
    store: Store,
    reservation: Option<Reservation>,
    outbox: Outbox,
    pending: Vec<Frame>,
    seed: Backup,
    keys: BTreeMap<Destination, (usize, KeyBackup)>,
    round: Option<Round>,
    instructions: Option<Instructions>,
}

impl Owner {
    fn wallet(&self) -> Result<Wallet> {
        Wallet::from_backup(&self.seed)
    }

    fn key(&self, to: Destination) -> Result<LocalKey> {
        let (_, backup) = self.keys.get(&to).context("another wallet's key")?;
        let key = LocalKey::restore(backup.clone())?;
        ensure!(key.address() == to);
        Ok(key)
    }

    fn begin(&mut self, funding: Box<FundingProof>, rows: Vec<Row>) -> Result<()> {
        ensure!(self.round.is_none(), "payment already in progress");
        let instructions = self.instructions.take().context("no wallet instructions")?;
        ensure!(
            funding.terms == instructions.terms,
            "funding dimensions changed"
        );
        let mut position = None;
        for (i, row) in rows.iter().enumerate() {
            if self.keys.contains_key(&destination(&row.source.output)?) {
                ensure!(
                    position.is_none() && self.keys.contains_key(&row.reserve),
                    "wrong funding route"
                );
                position = Some(i);
            }
        }
        let (opening, fully_funded_at) = funding.funded()?;
        let payments = Payments::begin(
            opening,
            funding.network,
            rows,
            instructions,
            &self.wallet()?,
            position,
            &self.seed,
        )?;
        self.round = Some(Round {
            payments,
            funding,
            fully_funded_at,
            approved: None,
            principal: None,
            publication: None,
            draft: None,
        });
        Ok(())
    }

    fn publish(&mut self) -> Result<Wtxid> {
        let round = self.round.as_ref().context("no round")?;
        let i = round.payments.contribution.context("not a funder")?;
        let row = &round.payments.rows[i];
        let parts = &round
            .approved
            .as_ref()
            .context("no approved transcript")?
            .parts;
        ensure!(round.principal.is_none(), "already published");
        let source = self.key(destination(&row.source.output)?)?;
        let key = self.key(row.reserve)?;
        let tx = row.sign(parts, i, source)?;
        let coin = Coin::at(&tx, 0)?;
        ensure!(
            key.address() == destination(&coin.output)?,
            "wrong reserve key"
        );
        self.active()?.principal = Some(Reserve { coin, key });
        self.outbox.hold(tx)
    }

    fn active(&mut self) -> Result<&mut Round> {
        self.round.as_mut().context("no active round")
    }

    fn register_key(&mut self, key: LocalKey) -> Result<Vec<u8>> {
        let result = encode(&key.script)?;
        let slot = self.keys.len();
        ensure!(
            self.keys
                .insert(key.address(), (slot, key.backup()))
                .is_none()
        );
        Ok(result)
    }

    /// Only a durable local approval can reach the one-use signer.
    /// No signature leaves the wallet in response to this request.
    fn authorize(&self, approval: Authorization, expected: [u8; 32]) -> Result<()> {
        let (slot, coin, draft) = approval.prepared(expected)?;
        let backup = self.store.existing(&format!("coin-{slot}"))?;
        let key = LocalKey::restore(backup)?;
        let mut signed = draft.clone();
        signed.input[0].witness = key.contribute(coin, draft)?;
        approval.issued(signed)?;
        Ok(())
    }

    fn process(&mut self, request: Request) -> Result<Vec<u8>> {
        if matches!(
            request,
            Request::PlanPayment
                | Request::PlanClose
                | Request::Prove
                | Request::Close
                | Request::Redeem(_)
        ) {
            let slot = self
                .reservation
                .take()
                .context("wallet outside preparation group")?;
            return slot.run(|| self.handle(request));
        }
        ensure!(self.reservation.is_none(), "awaiting group preparation");
        self.handle(request)
    }

    fn handle(&mut self, request: Request) -> Result<Vec<u8>> {
        match request {
            Request::Offline(task) => task.execute(&self.store, &self.seed),
            Request::Inbox(task) => task.execute(&self.store, &self.seed),
            Request::Reserve => {
                self.reservation = Some(self.store.reserve()?);
                encode(&())
            }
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

            Request::Reclaim(tip, coin, to, max_new_drafts) => {
                ensure!(self.round.is_none(), "reopen the funder separately");
                encode(&crate::signet::reclaim_owned(
                    &self.store,
                    tip,
                    coin,
                    to,
                    max_new_drafts,
                )?)
            }
            Request::Invoice(to) => {
                let book = self
                    .instructions
                    .as_ref()
                    .context("missing payment instructions")?;
                ensure!(
                    self.round.is_none() && self.keys.contains_key(&to),
                    "unknown backing key"
                );
                let request = encode(&(book.terms, to, book.deposit(), book.deposit_kind()))?;
                let body = self.seed.reopen()?.remember("deposit", &request, || {
                    Envelope::Deposit(self.wallet()?.issue(book.deposit(), book.deposit_kind())?)
                        .encode()
                })?;
                encode(&crate::settlement::invoice(
                    book.terms,
                    &Envelope::decode(&body)?,
                    to,
                )?)
            }
            Request::Export => {
                ensure!(self.round.is_none(), "reopen the holder");
                encode(&crate::exit::complete(
                    &self.seed,
                    bitcoin::Network::Signet,
                )?)
            }
            Request::Contribution(network) => {
                let issued = Authorization::reopen(&self.seed, network)?;
                encode(&issued.own(&self.store)?)
            }
            Request::Probe(index, number) => {
                ensure!(self.round.is_none(), "reopen the funder");
                encode(&crate::signet::Probe::run(
                    &self.seed,
                    &self.store,
                    &index,
                    number,
                )?)
            }
            Request::Select(number, expected) => {
                ensure!(self.round.is_none(), "reopen the funder");
                let review = Review::reopen(&self.seed, bitcoin::Network::Signet)?;
                review.select(&self.seed, &self.store, number, expected)?;
                encode(&())
            }
            Request::Prepared => {
                ensure!(self.round.is_none(), "reopen the funder");
                encode(&crate::signet::Prepared::read(&self.seed, &self.store)?)
            }
            Request::AuthorizePrepared(index, expected) => {
                ensure!(self.round.is_none(), "reopen the funder");
                let approval = crate::signet::check_prepared(&self.seed, &index, expected)?;
                self.authorize(approval, expected)?;
                encode(&())
            }
            Request::RestorePackage(index, evidence) => {
                ensure!(self.round.is_none(), "reopen the participant");
                encode(&crate::signet::restore_package(
                    &self.seed,
                    &self.store,
                    &index,
                    evidence,
                )?)
            }
            Request::Pending(index, tip, through) => {
                ensure!(self.round.is_none(), "reopen the participant");
                encode(&crate::signet::review_pending(
                    &self.seed, &index, tip, through,
                )?)
            }
            Request::Payouts(index, tip, id) => {
                ensure!(self.round.is_none(), "reopen the recipient");
                let verified = index.verify(bitcoin::Network::Signet, tip)?;
                let paid = verified.payment(id)?;
                encode(&crate::signet::inventory(
                    &self.store,
                    &self.seed,
                    &verified,
                    &paid,
                )?)
            }
            Request::Collect(index, tip, request) => {
                ensure!(self.round.is_none(), "reopen the collector");
                let verified = index.verify(bitcoin::Network::Signet, tip)?;
                encode(&request.spend(&self.store, &self.seed, &verified)?)
            }
            Request::Deposit(coin, to, change, plan, sats) => {
                let terms = plan.terms()?;
                if let Some(instructions) = &self.instructions {
                    ensure!(
                        instructions.terms == terms
                            && instructions.deposit() == sats
                            && instructions.deposit_kind() == plan.deposit,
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
                let request = encode(&(&coin, to, change, &plan, sats))?;
                let note = self.seed.reopen()?.remember("deposit", &request, || {
                    Envelope::Deposit(self.wallet()?.issue(sats, plan.deposit)?).encode()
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
                let invoice = self.wallet()?.payment_invoice(deposit);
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
            Request::Count(step, route) => {
                let active = self
                    .instructions
                    .as_ref()
                    .context("no instructions")?
                    .active(step)?;
                mix::submit(&route, &[u8::from(active)])?;
                encode(&())
            }
            Request::Begin(funding, rows) => {
                self.begin(funding, rows)?;
                encode(&())
            }
            Request::PlanPayment | Request::PlanClose => {
                ensure!(self.pending.is_empty(), "outstanding submission");
                let wallet = self.wallet()?;
                let round = self.round.as_mut().context("no active round")?;
                if matches!(request, Request::PlanClose) {
                    round.payments.plan_close(&wallet)?;
                } else {
                    let age = round.age()?;
                    round.payments.plan_payment(&wallet, &self.seed, age)?;
                }
                encode(&())
            }
            Request::Prove | Request::Close => {
                let wallet = self.wallet()?;
                let round = self.round.as_mut().context("no active round")?;
                ensure!(self.pending.is_empty(), "outstanding submission");
                self.pending = if matches!(request, Request::Close) {
                    round.payments.close(&wallet, &self.seed, &self.store)?
                } else {
                    let age = round.age()?;
                    vec![round.payments.prove(&wallet, &self.seed, age)?.into()]
                };
                encode(&())
            }
            Request::Submit(address) => {
                let frame = take_frame(&mut self.pending)?;
                mix::submit(&address, &frame)?;
                encode(&())
            }
            Request::Apply(raw) => {
                ensure!(self.pending.is_empty(), "window has not been submitted");
                let round = self.round.as_mut().context("no active round")?;
                let age = round.age()?;
                round
                    .payments
                    .apply(&PaymentWindow::decode(&raw)?, &self.seed, age)?;
                encode(&())
            }
            Request::Approve(raw) => {
                ensure!(self.pending.is_empty(), "undelivered withdrawal frames");
                let round = self.active()?;
                ensure!(round.approved.is_none(), "already approved");
                let parts = WitnessPlan::new(round.funding.terms, raw)?;
                let payees = round.payments.approve(round.funding.opening()?, &parts)?;
                round.approved = Some(Approval { parts, payees });
                encode(&())
            }
            Request::Publish => encode(&self.publish()?),
            Request::Review(txs) => {
                let round = self.round.as_mut().context("no active round")?;
                ensure!(
                    round.publication.is_none()
                        && (round.payments.contribution.is_none() || round.principal.is_some()),
                    "no pending publication"
                );
                let carriers =
                    read_publication(round.funding.terms, &round.funding.opening()?.coins, &txs)?;
                let plan = round.review(carriers, txs)?;
                let funder = match &round.principal {
                    Some(reserve) => {
                        let (slot, _) = self
                            .keys
                            .get(&reserve.key.address())
                            .context("missing reserve key")?;
                        Some((*slot, &reserve.coin))
                    }
                    None => None,
                };
                ensure!(
                    funder.is_some() == round.payments.contribution.is_some(),
                    "wrong wallet role"
                );
                Review::retain(&self.seed, &round.funding, &plan, funder)?;
                round.publication = Some(plan);
                encode(&())
            }
            Request::Prepare(coin, mut tx) => {
                let round = self.active()?;
                let reserve = round.check(&coin, &tx)?;
                let seq = reserve.key.prepare(&coin, &tx)?;
                round.draft = seq.map(|n| {
                    tx.input[0].sequence = bitcoin::Sequence(n);
                    tx
                });
                encode(&seq)
            }
            Request::Stage(coin, tx) => {
                let round = self.round.as_ref().context("no active round")?;
                round.check(&coin, &tx)?;
                ensure!(round.draft.as_ref() == Some(&tx), "no such prepared draft");
                let review = Review::reopen(&self.seed, round.funding.network)?;
                let number = crate::joint::draft_number(tx.lock_time)?;
                let agreement = review.agreement(number)?;
                review.select(&self.seed, &self.store, number, agreement)?;
                let saved = Authorization::reopen(&self.seed, round.funding.network)?;
                let (_, source, selected) = saved.prepared(agreement)?;
                ensure!(
                    source == &coin && selected == &tx,
                    "different retained draft"
                );
                encode(&agreement)
            }
            Request::Authorize(expected) => {
                let round = self.round.as_ref().context("no active round")?;
                let approval = Authorization::reopen(&self.seed, round.funding.network)?;
                let (_, coin, draft) = approval.prepared(expected)?;
                round.check(coin, draft)?;
                ensure!(
                    round.draft.as_ref() == Some(draft),
                    "draft changed after preparation"
                );
                self.authorize(approval, expected)?;
                encode(&())
            }
            Request::RetainSettlement(tx) => {
                let round = self.round.as_ref().context("no round")?;
                encode(
                    &round
                        .publication
                        .as_ref()
                        .context("unreviewed publication")?
                        .retain(&self.seed, &round.funding, &tx)?,
                )
            }
            Request::RelaySettlement(blocks) => {
                ensure!(self.round.is_none(), "reopen the settlement wallet");
                let saved = recover_settlement(&self.seed, &blocks)?;
                let parents = saved
                    .publication
                    .into_iter()
                    .map(|tx| self.outbox.hold(tx))
                    .collect::<Result<Vec<_>>>()?;
                encode(&(parents, self.outbox.hold(saved.settlement)?))
            }
            Request::Redeem(blocks) => {
                ensure!(self.round.is_none(), "reopen the wallet from its backup");
                ensure!(self.pending.is_empty(), "outstanding submission");
                let (slots, coins) =
                    recover(&Chain::confirmed(&blocks)?, &self.wallet()?, &self.seed)?;
                let mut collections = vec![];
                for (i, coin) in coins.into_iter().enumerate() {
                    let withdrawal = LocalKey::restore(
                        self.store.existing(&crate::payments::withdrawal_key(i))?,
                    )?;
                    let cash = LocalKey::issue(
                        &self.store,
                        &format!("collection-{i}"),
                        Purpose::Individual,
                    )?;
                    let tx = withdrawal.sign(&coin, sweep(&coin, cash.address())?)?;
                    collections.push(Collection::new(&tx, cash.script));
                }
                // Each collection goes into its own anonymous frame. Never
                // give the driver the per-owner list or even its length.
                self.pending = covered(&collections, slots)?;
                encode(&())
            }
        }
    }
}

pub(crate) fn wallet_seed(store: &Store) -> Result<Backup> {
    store.record("seed", || {
        Ok(Zeroizing::new(Wallet::new().backup().to_vec()))
    })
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
        reservation: None,
        seed: wallet_seed(&store)?,
        store,
        outbox: Outbox::default(),
        pending: vec![],
        keys: BTreeMap::new(),
        round: None,
        instructions: None,
    };
    local::serve(|request| owner.process(request))?;
    Ok(true)
}
