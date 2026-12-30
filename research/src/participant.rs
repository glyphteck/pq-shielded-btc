//! One disconnected process per owner. A wallet reopens its encrypted seed
//! locally and sends only public destinations, confirmed-plan checks and spends.
use crate::{
    chain::{Locked, PROOF_FEE, RATE, genesis, owner_fee},
    p2mr,
    program::{Images, Programs},
    wallet::{Address, Wallet},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, Wtxid, hashes::Hash as _};
use glyphteck_binding::{Hash, hash, lock};
use glyphteck_delivery::recovery::Store;
use glyphteck_delivery::{
    local::{self, Session, encode},
    parse_public_key, public_key,
};
use glyphteck_payments::{
    Delivery, Payment, p2mr as script,
    pool::{self, Pool},
    split::Split,
};
use glyphteck_regtest::{
    Coin,
    relay::{self, Outbox, Pending, Source},
    spending,
};
use rand::{Rng, rngs::OsRng};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{cell::RefCell, env, rc::Rc};

const WORKER: &str = "__research-wallet";

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Invoice {
    pub owner: Hash,
    public: Vec<u8>,
}
impl Invoice {
    pub(crate) fn new(wallet: &Wallet) -> Self {
        let address = wallet.address();
        Self {
            owner: address.owner,
            public: public_key(&address.kem),
        }
    }

    pub(crate) fn address(self) -> Result<Address> {
        Ok(Address {
            owner: self.owner,
            kem: parse_public_key(&self.public)?,
        })
    }
}

/// A wallet samples its own amount inside the agreed inclusive range.
/// An exact test amount can be supplied by making the endpoints equal.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AmountRange {
    pub min_sats: u64,
    pub max_sats: u64,
}

impl AmountRange {
    pub fn check(self, available: u64) -> Result<()> {
        ensure!(
            0 < self.min_sats && self.min_sats <= self.max_sats && self.max_sats < available,
            "payment range must leave positive change"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Intent {
    /// The coordinator supplies a range. The wallet chooses the amount.
    Pay {
        recipients: Vec<(Invoice, AmountRange)>,
        withdrawal: Option<u64>,
    },
    /// Fund one private note from two, with no external payment or withdrawal.
    Consolidate,
    /// Withdraw the entire local balance less the fee.
    Close,
}
#[derive(Serialize, Deserialize)]
pub(crate) enum Expected {
    Deposit(u64),
    Notes(usize),
}
#[derive(Serialize, Deserialize)]
struct View {
    coin: Coin,
    state: Vec<u8>,
    deliveries: Vec<u8>,
}
impl View {
    fn new<S: Payment>(tip: &Locked<S>, deliveries: &[Delivery]) -> Result<Self> {
        Ok(Self {
            coin: tip.coin.clone(),
            state: borsh::to_vec(&tip.state)?,
            deliveries: borsh::to_vec(deliveries)?,
        })
    }
    fn read<S: Payment>(&self, image: Hash) -> Result<Locked<S>> {
        let state: S = borsh::from_slice(&self.state)?;
        ensure!(
            self.coin.output.script_pubkey.as_bytes() == lock(image, state.root()),
            "unexpected confirmed state"
        );
        Ok(Locked {
            state,
            image,
            coin: self.coin.clone(),
        })
    }
}

#[derive(Serialize, Deserialize)]
enum Personal {
    Deposit(u64, Option<View>),
    OpenSplit,
    Collect,
}

#[derive(Serialize, Deserialize)]
enum Command {
    Address,
    Root(Hash),
    Check(View, Expected),
    Authorize(Action),
    Release(Wtxid, Vec<u8>),
    Independent(crate::independent::Task),
}

#[derive(Serialize, Deserialize)]
enum Action {
    Fund(Hash, Coin, Personal),
    Spend(View, Intent),
    Issue(View, [(Invoice, u64); 2]),
    Claim(View),
}

#[derive(Clone)]
pub(crate) struct Account(Rc<RefCell<Session>>);
pub(crate) struct Key {
    owner: Account,
    id: Hash,
    root: Hash,
}

impl Key {
    pub fn root(&self) -> Hash {
        self.root
    }
    pub fn output(&self, sats: u64) -> TxOut {
        TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::from_bytes(script(self.root)),
        }
    }
}

pub(crate) struct Funding {
    pub key: Key,
    pub coin: Coin,
}

pub(crate) fn collected(coin: &Coin) -> Hash {
    hash(
        b"shielded/collected/v1\0",
        &(coin.point.txid.to_byte_array(), coin.point.vout),
    )
}

impl Funding {
    fn authorize(&self, intent: Personal) -> Result<Pending<Account>> {
        ensure!(self.key.output(self.coin.sats()) == self.coin.output);
        self.key
            .owner
            .authorize(Action::Fund(self.key.id, self.coin.clone(), intent))
    }

    pub fn deposit(&self, amount: u64, running: Option<&Locked<Pool>>) -> Result<Transaction> {
        self.authorize(Personal::Deposit(
            amount,
            running.map(|tip| View::new(tip, &[])).transpose()?,
        ))?
        .deliver()
    }

    pub fn split(&self) -> Result<Transaction> {
        self.authorize(Personal::OpenSplit)?.deliver()
    }

    pub fn collect(payments: Vec<Self>) -> Result<Vec<Transaction>> {
        let ready = payments
            .iter()
            .map(|p| p.authorize(Personal::Collect))
            .collect::<Result<Vec<_>>>()?;
        let transactions = relay::deliver(ready)?;
        for (payment, tx) in payments.into_iter().zip(&transactions) {
            payment.check_collection(tx)?;
        }
        Ok(transactions)
    }

    fn check_collection(self, tx: &Transaction) -> Result<()> {
        ensure!(tx.input.len() == 1 && tx.input[0].previous_output == self.coin.point);
        let destination = self.key.owner.payout(collected(&self.coin))?;
        let value = self
            .coin
            .sats()
            .checked_sub(owner_fee(tx))
            .context("small withdrawal")?;
        ensure!(
            tx.output == [destination.output(value)],
            "collection destination or amount changed"
        );
        p2mr::verify_owner(tx, &[self.coin.output])
    }
}

impl Source for Account {
    fn submit(&self, id: Wtxid, route: Vec<u8>) -> Result<()> {
        self.ask(Command::Release(id, route))
    }
}

impl Account {
    pub fn new(store: &Store, role: &str) -> Result<Self> {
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
    fn ask<T: DeserializeOwned>(&self, request: Command) -> Result<T> {
        self.0.borrow_mut().ask(&request)
    }
    fn authorize(&self, action: Action) -> Result<Pending<Self>> {
        let id = self.ask(Command::Authorize(action))?;
        Ok(Pending::new(self.clone(), id))
    }
    pub fn invoice(&self) -> Result<Invoice> {
        self.ask(Command::Address)
    }
    pub(crate) fn independent<T: DeserializeOwned>(
        &self,
        task: crate::independent::Task,
    ) -> Result<T> {
        self.ask(Command::Independent(task))
    }
    pub fn payout(&self, id: Hash) -> Result<Key> {
        Ok(Key {
            owner: self.clone(),
            id,
            root: self.ask(Command::Root(id))?,
        })
    }
    // Each independent sender receives exactly one funding coin in a round.
    pub fn funding(&self) -> Result<Key> {
        self.payout(hash(b"shielded/regtest/funding/v1\0", &()))
    }
    pub fn check(
        &self,
        tip: &Locked<Pool>,
        history: &[Delivery],
        expected: Expected,
    ) -> Result<()> {
        self.ask(Command::Check(View::new(tip, history)?, expected))
    }
    pub fn spend(
        &self,
        tip: &Locked<Pool>,
        history: &[Delivery],
        intent: Intent,
    ) -> Result<Transaction> {
        self.authorize(Action::Spend(View::new(tip, history)?, intent))?
            .deliver()
    }
    pub fn issue(&self, tip: &Locked<Split>, targets: [(Invoice, u64); 2]) -> Result<Transaction> {
        self.authorize(Action::Issue(View::new(tip, &[])?, targets))?
            .deliver()
    }
    pub fn claim(&self, tip: &Locked<Split>, deliveries: &[Delivery; 2]) -> Result<Transaction> {
        self.authorize(Action::Claim(View::new(tip, deliveries)?))?
            .deliver()
    }
}

pub(crate) fn collection(point: bitcoin::OutPoint, root: Hash, sats: u64) -> Result<Transaction> {
    let out = TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(script(root)),
    };
    let mut tx = spending(point, vec![out]);
    let amount = sats
        .checked_sub(owner_fee(&tx))
        .context("small withdrawal")?;
    ensure!(
        amount >= tx.output[0].script_pubkey.minimal_non_dust().to_sat(),
        "collection below dust"
    );
    tx.output[0].value = Amount::from_sat(amount);
    Ok(tx)
}

/// The control pipe carries an intent and a previous coin. All destinations,
/// program identifiers, fees and signing bytes are chosen inside this wallet.
fn fund(w: &Wallet, id: Hash, coin: Coin, action: Personal) -> Result<Transaction> {
    let key = w.payout(id)?;
    let mut tx = match action {
        Personal::Deposit(sats, None) => {
            let deposit = w.deposit(sats)?;
            genesis::<Pool>(Images::pinned()?.pool, &coin, &deposit)?.0
        }
        Personal::Deposit(sats, Some(view)) => {
            let app = Programs::pinned()?.pool;
            let tip = view.read::<Pool>(app.id())?;
            let deposit = w.deposit(sats)?;
            let event = (pool::Event::Deposit(deposit), pool::Secrets::Deposit);
            return tip.construct(&app, event, Some((coin, key)));
        }
        Personal::OpenSplit => genesis::<Split>(Images::pinned()?.split, &coin, &w.owner())?.0,
        Personal::Collect => {
            let root = w.payout(collected(&coin))?.root();
            collection(coin.point, root, coin.sats())?
        }
    };
    let fee = coin
        .sats()
        .checked_sub(tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>())
        .context("underfunded payment")?;
    ensure!(fee == owner_fee(&tx), "incorrect personal fee");
    key.sign(&mut tx, &[coin.output])?;
    ensure!(tx.vsize() as u64 * RATE == fee);
    Ok(tx)
}

fn authorize(w: &Wallet, task: Action) -> Result<Transaction> {
    match task {
        Action::Fund(id, coin, action) => fund(w, id, coin, action),
        Action::Spend(view, intent) => {
            let app = Programs::pinned()?.pool;
            let mut tip = view.read::<Pool>(app.id())?;
            let history: Vec<Delivery> = borsh::from_slice(&view.deliveries)?;
            drop(view);
            let holder = crate::WalletWitness::restore(w, &tip.state, &history)?;
            drop(history);
            let notes = holder.inputs(w)?;
            let available = notes
                .iter()
                .try_fold(0u64, |sum, n| sum.checked_add(n.value))
                .and_then(|n| n.checked_sub(PROOF_FEE))
                .context("insufficient payment balance")?;
            let (to, withdraw) = match intent {
                Intent::Pay {
                    recipients,
                    withdrawal,
                } => {
                    let budget = available
                        .checked_sub(withdrawal.unwrap_or(0))
                        .context("insufficient funds after withdrawal")?;
                    let paired = recipients.len() == 2;
                    ensure!(
                        (1..=2).contains(&recipients.len()),
                        "invalid recipient count"
                    );
                    let mut to = Vec::new();
                    for (invoice, range) in recipients {
                        range.check(budget)?;
                        ensure!(
                            !paired || range.min_sats == range.max_sats,
                            "two payments need exact amounts"
                        );
                        let amount = OsRng.gen_range(range.min_sats..=range.max_sats);
                        to.push((invoice.address()?, amount));
                    }
                    (to, withdrawal)
                }
                Intent::Consolidate => (Vec::new(), None),
                Intent::Close => (Vec::new(), Some(available)),
            };
            let action = w.spend(&tip.state, notes, to, withdraw, PROOF_FEE)?;
            tip.state = holder.prepare(&tip.state.update_paths(&action.0))?;
            tip.construct(&app, action, None)
        }
        Action::Issue(view, [(a, x), (b, y)]) => {
            let app = Programs::pinned()?.split;
            let tip = view.read::<Split>(app.id())?;
            let action = w.issue((a.address()?, x), (b.address()?, y))?;
            tip.construct(&app, action, None)
        }
        Action::Claim(view) => {
            let app = Programs::pinned()?.split;
            let tip = view.read::<Split>(app.id())?;
            let claims: Vec<Delivery> = borsh::from_slice(&view.deliveries)?;
            let action = w.claim(claims.as_slice().try_into()?, PROOF_FEE)?;
            tip.construct(&app, action, None)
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
    let saved = Wallet::create(&store)?;
    let mut outbox = Outbox::default();
    local::serve(|cmd| {
        let w = Wallet::recover(&saved)?;
        match cmd {
            Command::Independent(task) => task.execute(&store, &saved, w),
            Command::Address => encode(&Invoice::new(&w)),
            Command::Root(id) => encode(&w.payout(id)?.root()),
            Command::Check(view, expected) => {
                let tip = view.read::<Pool>(Images::pinned()?.pool)?;
                let history: Vec<Delivery> = borsh::from_slice(&view.deliveries)?;
                let notes = w.scan(&tip.state, &history)?;
                match expected {
                    Expected::Deposit(amount) => ensure!(
                        notes.len() == 1 && notes[0].value == amount,
                        "unexpected deposit"
                    ),
                    Expected::Notes(count) => {
                        ensure!(notes.len() == count, "unexpected receipt count")
                    }
                }
                encode(&())
            }
            Command::Release(id, route) => encode(&outbox.release(id, &route)?),
            Command::Authorize(action) => {
                let point = match &action {
                    Action::Fund(_, coin, _) => coin.point,
                    Action::Spend(view, _) | Action::Issue(view, _) | Action::Claim(view) => {
                        view.coin.point
                    }
                };
                let images = Images::pinned()?;
                let identity = encode(&(images.pool, images.split, PROOF_FEE, &action))?;
                let name = format!("spend-{}-{}", point.txid, point.vout);
                let tx = saved
                    .reopen()?
                    .remember(&name, &identity, || authorize(&w, action))?;
                ensure!(tx.input.first().is_some_and(|i| i.previous_output == point));
                encode(&outbox.hold(tx)?)
            }
        }
    })?;
    Ok(true)
}
