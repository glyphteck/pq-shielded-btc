//! The synchronous convenience host and event-driven clients drive identical
//! tasks. Secret state, signing and compare-and-swap retries stay inside Rust.
use super::{
    Activity, Balance, Chain, Checkpoint, Coin, Failure, Funding, Inscriptions, Inventory,
    Operation, Output, ReceiveAddress, Record, Result, Review, Session, Status, Storage, Utxo,
    WalletInfo, Write,
};
use crate::bitcoin_store::Reference;
use bitcoin::{BlockHash, Network, OutPoint, Transaction, Txid};
use glyphteck_effects::{Host, Machine, Step};

pub type Task<T> = Machine<Effect, Result<Reply>, Result<T>>;

pub enum Effect {
    Read(Reference),
    Write {
        reference: Reference,
        expected: Option<String>,
        ciphertext: Vec<u8>,
    },
    Select(Network),
    BlockHash(u32),
    Checkpoint,
    Activity(String),
    Unspent(String),
    Output(OutPoint),
    Transaction(Txid),
    Status(Txid),
    Ord {
        path: String,
        limit: usize,
    },
    Broadcast(Vec<u8>),
}

pub enum Reply {
    Read(Option<Record>),
    Write(Write),
    Selected,
    BlockHash(BlockHash),
    Checkpoint(Checkpoint),
    Activity(Activity),
    Unspent(Vec<Coin>),
    Output(Output),
    Transaction(Transaction),
    Status(Option<Status>),
    Ord(Option<Vec<u8>>),
    Broadcast(Txid),
}

pub(super) struct Driver {
    pub session: Session,
    pub io: Host<Effect, Result<Reply>>,
}

/// Run on a worker when a provider blocks. Use Session directly to suspend
/// across an asynchronous host request without parking a thread.
pub struct Wallet<'a> {
    session: Session,
    storage: &'a mut dyn Storage,
    chain: &'a mut dyn Chain,
}

impl<'a> Wallet<'a> {
    pub fn open(
        master: &[u8; 32],
        application: &str,
        namespace: &str,
        network: Network,
        storage: &'a mut dyn Storage,
        chain: &'a mut dyn Chain,
    ) -> Result<Self> {
        Ok(Self {
            session: Session::open(master, application, namespace, network)?,
            storage,
            chain,
        })
    }

    fn resolve(&mut self, effect: Effect) -> Result<Reply> {
        Ok(match effect {
            Effect::Read(reference) => Reply::Read(self.storage.read(&reference)?),
            Effect::Write {
                reference,
                expected,
                ciphertext,
            } => Reply::Write(
                self.storage
                    .write(&reference, expected.as_deref(), ciphertext)?,
            ),
            // The convenience host has one chain. Only an async host can
            // service the cross-network account retirement commands.
            Effect::Select(_) => return Err(Failure::new("cross-network provider required")),
            Effect::BlockHash(height) => Reply::BlockHash(self.chain.block_hash(height)?),
            Effect::Checkpoint => Reply::Checkpoint(self.chain.checkpoint()?),
            Effect::Activity(address) => Reply::Activity(self.chain.activity(&address)?),
            Effect::Unspent(address) => Reply::Unspent(self.chain.unspent(&address)?),
            Effect::Output(point) => Reply::Output(self.chain.output(point)?),
            Effect::Transaction(id) => Reply::Transaction(self.chain.transaction(id)?),
            Effect::Status(id) => Reply::Status(self.chain.status(id)?),
            Effect::Ord { path, limit } => Reply::Ord(self.chain.ord(&path, limit)?),
            Effect::Broadcast(bytes) => Reply::Broadcast(self.chain.broadcast(&bytes)?),
        })
    }

    fn run<T>(&mut self, mut task: Task<T>) -> Result<T> {
        let mut observation = None;
        loop {
            match task
                .step(observation.take())
                .map_err(|_| Failure::new("closed bitcoin wallet"))?
            {
                Step::Request(effect) => observation = Some(self.resolve(effect)),
                Step::Done(result) => return result,
            }
        }
    }

    pub fn wallets(&mut self) -> Result<Vec<WalletInfo>> {
        self.run(self.session.wallets())
    }

    pub fn create(&mut self, name: &str) -> Result<WalletInfo> {
        self.run(self.session.create(name))
    }

    pub fn savings_wallet(&mut self, create: bool) -> Result<Option<WalletInfo>> {
        self.run(self.session.savings_wallet(create))
    }

    pub fn rename(&mut self, wallet_id: &str, name: &str) -> Result<WalletInfo> {
        self.run(self.session.rename(wallet_id, name))
    }

    pub fn inventory(&mut self, wallet_id: &str) -> Result<Inventory> {
        self.run(self.session.inventory(wallet_id))
    }

    pub fn balance(&mut self, wallet_id: &str) -> Result<Balance> {
        self.run(self.session.balance(wallet_id))
    }

    pub fn inscriptions(&mut self, wallet_id: &str) -> Result<Inscriptions> {
        self.run(self.session.inscriptions(wallet_id))
    }

    pub fn address(&mut self, wallet_id: &str) -> Result<ReceiveAddress> {
        self.run(self.session.address(wallet_id))
    }

    pub fn utxos(&mut self, wallet_id: &str) -> Result<Vec<Utxo>> {
        self.run(self.session.utxos(wallet_id))
    }

    pub fn prepare_payment(
        &mut self,
        wallet_id: &str,
        operation_id: [u8; 16],
        funding: Funding<'_>,
        destination: &str,
        amount_sats: u64,
    ) -> Result<Review> {
        self.run(self.session.prepare_payment(
            wallet_id,
            operation_id,
            funding,
            destination,
            amount_sats,
        ))
    }

    pub fn prepare_publication(
        &mut self,
        wallet_id: &str,
        funding: Funding<'_>,
        recipient: &str,
        data: &[u8],
        content_type: &str,
        postage_sats: u64,
    ) -> Result<Review> {
        self.run(self.session.prepare_publication(
            wallet_id,
            funding,
            recipient,
            data,
            content_type,
            postage_sats,
        )?)
    }

    pub fn prepare_transfer(
        &mut self,
        wallet_id: &str,
        funding: Funding<'_>,
        inscription_id: &str,
        destination: &str,
    ) -> Result<Review> {
        self.run(
            self.session
                .prepare_transfer(wallet_id, funding, inscription_id, destination),
        )
    }

    pub fn send(&mut self, approved: &Review) -> Result<Operation> {
        self.run(self.session.send(approved, None)?)
    }

    pub fn operations(&mut self) -> Result<Vec<Operation>> {
        self.run(self.session.operations(None))
    }

    pub fn operation(&mut self, id: &str) -> Result<Operation> {
        self.run(self.session.operation(id, None))
    }

    pub fn cancel(&mut self, id: &str) -> Result<Operation> {
        self.run(self.session.cancel(id, None))
    }

    pub fn resume(&mut self, id: &str) -> Result<Operation> {
        self.run(self.session.resume(id, None))
    }
}
