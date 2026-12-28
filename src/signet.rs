//! Stock public signet. All wallet keys are disposable and local. The only
//! bitcoin-cli calls read the active chain or dry-run transactions. Neither
//! the coordinator nor the indexer needs a sponsor's wallet credentials.
use crate::{
    Plan,
    exit::{Authorization, Evidence, PendingSettlement, Review, Share},
    index::{Checkpoint, FundingProof, Index},
    joint::{self, Policy},
    participant::Agent,
    pqsb::{Key, Purpose, fee},
    settlement::Row,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Address, Amount, BlockHash, Network, ScriptBuf, Transaction, TxOut, Txid,
    blockdata::constants::genesis_block, consensus::encode::serialize_hex,
};
use glyphteck_delivery::{
    local::encode,
    recovery::{Backup, Store},
};
use glyphteck_regtest::{Coin, check_package_result, round};
use serde::{Deserialize, Serialize};
use std::{
    io::Write,
    num::NonZeroU32,
    path::Path,
    process::{Command, Stdio},
};

pub use crate::joint::{Coverage, PackageStatus, PayoutLocation};

mod payouts;
pub(crate) use payouts::inventory;
pub use payouts::{Inventory as PayoutInventory, Output as WalletPayout, Status as PayoutStatus};

const NET: Network = Network::Signet;

#[cfg(test)]
#[path = "../tests/rounds/signet.rs"]
mod tests;

struct Core;
impl Core {
    fn call(method: &str, params: &str) -> Result<Vec<u8>> {
        // The signed transaction hex can exceed the operating system's
        // command line limit. Do not put transaction data in argv.
        ensure!(
            matches!(
                method,
                "getblockhash"
                    | "getblockchaininfo"
                    | "gettxout"
                    | "gettxspendingprevout"
                    | "getmempoolinfo"
                    | "getmempoolcluster"
                    | "testmempoolaccept"
            ),
            "unexpected core method"
        );
        let mut child = Command::new("bitcoin-cli")
            .args(["-signet", "-rpcconnect=127.0.0.1", "-stdin", method])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let mut input = child.stdin.take().context("missing core input")?;
        let sent = if params.is_empty() {
            Ok(())
        } else {
            writeln!(input, "{params}")
        };
        drop(input);
        let response = child.wait_with_output()?;
        sent?;
        ensure!(
            response.status.success(),
            "local signet core rejected {method}"
        );
        Ok(response.stdout)
    }

    fn block_hash(height: u32) -> Result<BlockHash> {
        Ok(
            std::str::from_utf8(&Self::call("getblockhash", &height.to_string())?)?
                .trim()
                .parse()?,
        )
    }

    // Recovery and spend status must see the same selected tip as the
    // UTXO and mempool queries. A funding checkpoint may be older.
    fn current(index: &Index) -> Result<Checkpoint> {
        let tip = Self::checkpoint(index)?;
        ensure!(
            Core.chain_tip()? == tip && index.tip()? == tip,
            "refresh the signet index"
        );
        Ok(tip)
    }

    fn checkpoint(index: &Index) -> Result<Checkpoint> {
        let height = index.tip()?.height;
        ensure!(
            Self::block_hash(0)? == genesis_block(NET).block_hash(),
            "wrong signet node"
        );
        Ok(Checkpoint {
            height,
            hash: Self::block_hash(height)?,
        })
    }
}

/// A signet participant checks the age of a new payment against its own
/// local node, even if the coordinator sent an old funding checkpoint.
pub(crate) fn observed_height(funding: &FundingProof) -> Result<u32> {
    let tip = Core.chain_tip()?;
    Core.check_tip(funding)?;
    ensure!(tip == Core.chain_tip()?, "signet tip changed");
    ensure!(
        tip.height >= funding.checkpoint.height,
        "signet tip behind funding"
    );
    Ok(tip.height)
}

impl Policy for Core {
    fn chain_tip(&self) -> Result<Checkpoint> {
        let reply = Self::call("getblockchaininfo", "")?;
        let (height, hash) = glyphteck_regtest::check_chain_tip(&reply, "signet")?;
        Ok(Checkpoint { height, hash })
    }

    fn limits(&self) -> Result<glyphteck_regtest::mempool::Limits> {
        Ok(serde_json::from_slice(&Self::call("getmempoolinfo", "")?)?)
    }

    fn connected(&self, parents: &[Txid]) -> Result<glyphteck_regtest::mempool::Connected> {
        glyphteck_regtest::mempool::Connected::read(parents, |id| {
            Ok(serde_json::from_slice(&Self::call(
                "getmempoolcluster",
                &id.to_string(),
            )?)?)
        })
    }

    fn confirmed_unspent(&self, coin: &Coin, tip: Checkpoint) -> Result<bool> {
        let point = coin.point;
        let result = Self::call(
            "gettxout",
            &format!("{}\n{}\nfalse", point.txid, point.vout),
        )?;
        glyphteck_regtest::check_unspent_result(&result, coin, tip.hash)
    }
    fn pending(&self, points: &[bitcoin::OutPoint]) -> Result<glyphteck_regtest::mempool::Spends> {
        // Do not interpret a node still loading its mempool as seeing no spends.
        self.limits()?;
        glyphteck_regtest::mempool::read(points, |args, options| {
            let params = format!(
                "{}\n{}",
                serde_json::to_string(&args)?,
                serde_json::to_string(&options)?
            );
            Ok(serde_json::from_slice(&Self::call(
                "gettxspendingprevout",
                &params,
            )?)?)
        })
    }

    fn check_tip(&self, funding: &FundingProof) -> Result<()> {
        ensure!(
            funding.network == NET && Self::checkpoint(&funding.index)? == funding.checkpoint,
            "funding changed"
        );
        Ok(())
    }
    fn check(&self, spends: &[(&Transaction, u64)]) -> Result<()> {
        let raw = spends
            .iter()
            .map(|(tx, _)| serialize_hex(*tx))
            .collect::<Vec<_>>();
        let result = Self::call("testmempoolaccept", &serde_json::to_string(&raw)?)?;
        check_package_result(&result, spends)
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Request {
    address: String,
    sats: u64,
    data: String,
}

impl Request {
    fn new(output: TxOut, marker: Vec<u8>) -> Result<Self> {
        Ok(Self {
            address: Address::from_script(&output.script_pubkey, NET)?.to_string(),
            sats: output.value.to_sat(),
            data: hex::encode(marker),
        })
    }
    fn output(&self) -> Result<TxOut> {
        Ok(TxOut {
            value: Amount::from_sat(self.sats),
            script_pubkey: self
                .address
                .parse::<Address<_>>()?
                .require_network(NET)?
                .script_pubkey(),
        })
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Invoices {
    network: Network,
    deposits: Vec<Request>,
}

#[derive(Clone, Copy)]
enum Stage {
    Invoice,
    Settle,
}

struct Session {
    plan: Plan,
    wallets: Vec<Agent>,
    requests: Invoices,
}

impl Session {
    fn open(store: &Store, dir: &Path, stage: Stage) -> Result<Self> {
        let dir = dir.canonicalize()?;
        let plan = Plan::read(&dir)?;
        let terms = plan.terms()?;
        ensure!(
            terms.refunds == 0,
            "omit the synthetic refund exercise on signet"
        );
        store.remember("plan", &encode(&plan)?, || Ok(()))?;
        let wallets = (0..plan.wallets.len())
            .map(|i| {
                let role = format!("wallet-{i}");
                match stage {
                    Stage::Invoice => Agent::start(store, &role),
                    Stage::Settle => Agent::resume(store, &role),
                }
            })
            .collect::<Result<Vec<_>>>()?;
        joint::register(&plan, &dir, &wallets)?;
        let mut deposits = Vec::new();
        for wallet in &wallets[..terms.funders] {
            let owner = match stage {
                Stage::Invoice => wallet.issue(Purpose::Individual)?,
                Stage::Settle => wallet.reopen()?,
            };
            let (output, marker) = wallet.invoice(owner.address())?;
            deposits.push(Request::new(output, marker)?);
        }
        Ok(Self {
            plan,
            wallets,
            requests: Invoices {
                network: NET,
                deposits,
            },
        })
    }
}

/// Write public deposit requests. Every sponsor funds output zero and
/// places exactly the provided data in a final zero-value OP_RETURN.
pub fn invoices(plan: &Path, file: &Path) -> Result<()> {
    ensure!(!file.try_exists()?, "choose a new invoice file");
    Store::session("signet", file, |store| {
        let session = Session::open(store, plan, Stage::Invoice)?;
        round::save(file, &session.requests)
    })
}

fn write(holder: Agent, file: &Path) -> Result<()> {
    round::save(file, &holder.export()?.raw())
}

/// Validate all confirmed deposits against a local node's selected public
/// signet branch, then use the same proof, fee and authorization path as regtest.
pub fn settle(
    plan: &Path,
    file: &Path,
    history: &Path,
    out: &Path,
    max_new_drafts: NonZeroU32,
) -> Result<()> {
    ensure!(!out.try_exists()?, "choose a new package file");
    let requests: Invoices = round::read(file)?;
    let index: Index = round::read(history)?;
    let checkpoint = Core::checkpoint(&index)?;
    let verified = index.verify(NET, checkpoint)?;
    Store::session("signet", file, |store| {
        let session = Session::open(store, plan, Stage::Settle)?;
        ensure!(session.requests == requests, "invoices changed");
        let terms = session.plan.terms()?;
        let deposits = requests
            .deposits
            .iter()
            .map(|req| verified.matching_deposit(&req.output()?, &hex::decode(&req.data)?))
            .collect::<Result<Vec<_>>>()?;
        let funding = FundingProof::new(terms, &index, &verified, deposits)?;
        let opening = funding.opening()?;
        let service = session
            .plan
            .publisher
            .paid()
            .then(|| Agent::start(store, "publisher"))
            .transpose()?;
        let mut funders = Vec::new();
        for (i, id) in funding.deposits.iter().enumerate() {
            let wallet = &session.wallets[i];
            let source = opening
                .coins
                .iter()
                .find(|coin| coin.point.txid == *id)
                .context("missing backed note")?
                .clone();
            let row = Row {
                source,
                reserve: wallet.issue(Purpose::Joint)?.address(),
                service: service
                    .as_ref()
                    .map(|p| p.issue(Purpose::Individual).map(|k| k.address()))
                    .transpose()?,
            };
            funders.push((row, wallet.clone()));
        }
        let holder = joint::clear(
            store,
            &Core,
            &funding,
            funders,
            &session.wallets,
            &session.plan,
            max_new_drafts,
        )?;
        drop(session);
        write(Agent::resume(store, &format!("wallet-{holder}"))?, out)
    })
}

/// Reopen just one holder. No invoice contents, peer, chain service or
/// signing call is required to reproduce the exact, already signed bytes.
pub fn recover(file: &Path, slot: usize, out: &Path) -> Result<()> {
    ensure!(!out.try_exists()?, "choose a new recovery file");
    Store::session("signet", file, |store| {
        write(Agent::resume(store, &format!("wallet-{slot}"))?, out)
    })
}

/// A peer only needs the agreement, attempt number and readiness bit.
/// This says nothing about whether any participant has signed.
#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
pub struct Probe {
    pub number: u32,
    pub agreement: String,
    pub ready: bool,
}

impl Probe {
    pub(crate) fn run(seed: &Backup, store: &Store, index: &Index, number: u32) -> Result<Self> {
        let review = Review::reopen(seed, NET)?;
        let agreement = hex::encode(review.agreement(number)?);
        let (funding, sources) = check_review(&review, index)?;
        let ready = review.probe(seed, store, number)?;
        // A fresh attempt can take longer than a block. A stale index
        // must not be reported as current. The wallet keeps its work.
        Core.require_funding(&funding, &sources)?;
        ensure!(
            Core.chain_tip()? == funding.checkpoint,
            "signet tip changed"
        );
        Ok(Self {
            number,
            agreement,
            ready,
        })
    }
}

/// Prepare one candidate against the locally reviewed payout, without
/// requiring any other wallet online. This can be CPU intensive.
pub fn probe(file: &Path, slot: usize, history: &Path, number: u32) -> Result<Probe> {
    let index: Index = round::read(history)?;
    Store::session("signet", file, |store| {
        Agent::resume(store, &format!("wallet-{slot}"))?.probe(index, number)
    })
}

fn agreement_id(agreement: &str) -> Result<[u8; 32]> {
    let mut expected = [0; 32];
    hex::decode_to_slice(agreement, &mut expected)?;
    Ok(expected)
}

/// Pin a successful local attempt. Neither a new proposal, a sequence
/// nor a destination can be supplied by another party.
pub fn select(file: &Path, slot: usize, number: u32, agreement: &str) -> Result<()> {
    let expected = agreement_id(agreement)?;
    Store::session("signet", file, |store| {
        Agent::resume(store, &format!("wallet-{slot}"))?.select(number, expected)
    })
}

/// Private to one participant. The agreement is identical across the
/// group. The reserve, local sequence and decision state identify a wallet.
#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
pub struct Prepared {
    pub number: u32,
    pub agreement: String,
    pub reserve: bitcoin::OutPoint,
    pub reserve_sats: u64,
    pub sequence: u32,
    pub withdrawals: usize,
    pub state: Decision,
}

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Unsigned,
    /// The signer was interrupted after committing to this exact payout.
    Pending,
    Signed,
    OtherSpend,
}

impl Prepared {
    pub(crate) fn read(seed: &Backup, store: &Store) -> Result<Self> {
        let approval = Authorization::reopen(seed, NET)?;
        Self::from_approval(&approval, store)
    }

    pub(crate) fn from_approval(approval: &Authorization, store: &Store) -> Result<Self> {
        use glyphteck_delivery::recovery::SigningState;
        let agreement = approval.agreement()?;
        let (slot, coin, draft) = approval.prepared(agreement)?;
        let key = store.existing(&format!("coin-{slot}"))?;
        let intent = crate::pqsb::Request::new(coin, draft).intent()?;
        let state = match key.reopen()?.signing_state_for(&intent)? {
            None => Decision::OtherSpend,
            Some(SigningState::Unused) => Decision::Unsigned,
            Some(SigningState::Pending) => Decision::Pending,
            Some(SigningState::Signed(raw)) => {
                approval.issued(bitcoin::consensus::deserialize(&raw)?)?;
                Decision::Signed
            }
        };
        Ok(Self {
            number: joint::draft_number(draft.lock_time)?,
            agreement: hex::encode(agreement),
            reserve: coin.point,
            reserve_sats: coin.sats(),
            sequence: draft.input[0].sequence.0,
            withdrawals: draft
                .output
                .len()
                .checked_sub(1)
                .context("missing settlement")?,
            state,
        })
    }
}

/// No node, signer, peer or payment file is required to read an approval.
pub fn prepared(file: &Path, slot: usize) -> Result<Prepared> {
    Store::session("signet", file, |store| {
        Agent::resume(store, &format!("wallet-{slot}"))?.prepared()
    })
}

/// Explicit authorization only. No caller-supplied draft, new payment,
/// replacement destination, contribution export or broadcast.
pub fn authorize(file: &Path, slot: usize, history: &Path, agreement: &str) -> Result<()> {
    let expected = agreement_id(agreement)?;
    let index: Index = round::read(history)?;
    Store::session("signet", file, |store| {
        Agent::resume(store, &format!("wallet-{slot}"))?.authorize_prepared(index, expected)
    })
}

pub(crate) fn check_prepared(
    seed: &Backup,
    index: &Index,
    expected: [u8; 32],
) -> Result<Authorization> {
    let approved = Authorization::reopen(seed, NET)?;
    approved.prepared(expected)?;
    check_review(&approved.review, index)?;
    Ok(approved)
}

fn check_review(review: &Review, index: &Index) -> Result<(FundingProof, Vec<Coin>)> {
    let tip = Core::current(index)?;
    let result = review.check_prepared(&Core, index, tip)?;
    ensure!(Core.chain_tip()? == tip, "signet tip changed");
    Ok(result)
}

/// Return just one completed contribution. It carries a spend
/// authorization and must be delivered only to the intended participants.
pub fn contribution(file: &Path, slot: usize, out: &Path) -> Result<()> {
    ensure!(!out.try_exists()?, "choose a new contribution file");
    Store::session("signet", file, |store| {
        let share = Agent::resume(store, &format!("wallet-{slot}"))?.contribution(NET)?;
        round::save(out, &share.export()?)
    })
}

/// Recover after loss of the coordinator, before any holder received
/// the final package. A funder contributes its own saved signature.
/// A recipient supplies the complete set. Both need their local approval.
pub fn assemble(
    file: &Path,
    slot: usize,
    history: &Path,
    out: &Path,
    others: &[&Path],
) -> Result<()> {
    glyphteck_delivery::mix::check_batch(
        others.len().max(1),
        glyphteck_delivery::mix::TRANSACTION_WIDTH,
    )?;
    let peers = others
        .iter()
        .map(|path| {
            ensure!(path.metadata()?.len() <= 16_386, "oversize contribution");
            Share::read(&round::read::<String>(path)?)
        })
        .collect::<Result<Vec<_>>>()?;
    rescue(file, slot, history, out, Evidence::Contributions(peers))
}

/// Recover with no contribution files once the approved spend is visible
/// to this node. The holder supplies the original publication from its review.
pub fn observe(file: &Path, slot: usize, history: &Path, out: &Path) -> Result<()> {
    rescue(file, slot, history, out, Evidence::Observed)
}

fn rescue(file: &Path, slot: usize, history: &Path, out: &Path, evidence: Evidence) -> Result<()> {
    ensure!(!out.try_exists()?, "choose a new package file");
    let index = round::read(history)?;
    let saved = Store::session("signet", file, |store| {
        Agent::resume(store, &format!("wallet-{slot}"))?.restore_package(index, evidence)
    })?;
    round::save(out, &saved.raw())
}

pub(crate) fn restore_package(
    seed: &Backup,
    store: &Store,
    index: &Index,
    evidence: Evidence,
) -> Result<PendingSettlement> {
    let tip = Core::current(index)?;
    let view = index.verify(NET, tip)?;
    let saved = Authorization::reopen(seed, NET)?.restore(seed, store, &Core, &view, evidence)?;
    ensure!(Core.chain_tip()? == tip, "signet tip changed");
    Ok(saved)
}

/// Anyone holding the original signed package can check publication
/// without opening a wallet or submitting a transaction.
pub fn status(package: &Path, history: &Path) -> Result<PackageStatus> {
    read_package(package, history, joint::status)
}

/// Any holder of the complete raw transactions can restore the remaining
/// relay work. The machine running this command needs no wallet state.
pub fn resume(package: &Path, history: &Path, out: &Path) -> Result<()> {
    ensure!(!out.try_exists()?, "choose a new package file");
    let plan = read_package(package, history, joint::preflight)?;
    ensure!(
        !plan.now.is_empty(),
        "nothing to relay here. refresh after confirmation or eviction before crediting a payment"
    );
    if !plan.deferred.is_empty() {
        eprintln!(
            "{} transactions deferred by cluster limits. refresh the index and resume from the original package after confirmation",
            plan.deferred.len()
        );
    }
    round::save(out, &plan.now.iter().map(serialize_hex).collect::<Vec<_>>())
}

fn read_package<T>(
    package: &Path,
    history: &Path,
    read: impl FnOnce(&Core, &crate::index::Verified, &[Transaction], &Transaction) -> Result<T>,
) -> Result<T> {
    let saved = PendingSettlement::decode(round::read(package)?)?;
    let index: Index = round::read(history)?;
    let checkpoint = Core::current(&index)?;
    let view = index.verify(NET, checkpoint)?;
    let pending = read(&Core, &view, &saved.publication, &saved.settlement)?;
    ensure!(Core.chain_tip()? == checkpoint, "signet tip changed");
    Ok(pending)
}

/// Slots refer to local keys, not the order of outputs in the blockchain.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub enum Collector {
    Payee { wallet: usize, vout: u32 },
    Publisher(usize),
}

impl Collector {
    fn role(self) -> String {
        match self {
            Self::Payee { wallet, .. } => format!("wallet-{wallet}"),
            Self::Publisher(_) => "publisher".into(),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Sweep {
    id: Txid,
    collector: Collector,
    to: ScriptBuf,
    min_confirmations: NonZeroU32,
}

impl Sweep {
    /// Both collections require the last piece of the payment to reach
    /// the requested depth before reserving an address or using a key.
    pub(crate) fn spend(
        self,
        store: &Store,
        seed: &Backup,
        view: &crate::index::Verified,
    ) -> Result<Transaction> {
        let paid = view.payment(self.id)?;
        paid.require_confirmations(self.min_confirmations)?;
        let to = self.to;
        ensure!(
            paid.payouts
                .iter()
                .chain(&paid.publisher)
                .all(|coin| coin.output.script_pubkey != to),
            "destination already used by the settlement"
        );
        let (key, coin) = match self.collector {
            Collector::Payee { vout, .. } => {
                let i = owned(seed, &paid)?
                    .iter()
                    .position(|coin| coin.point.vout == vout)
                    .context("not an approved wallet payout")?;
                let coin = paid
                    .payouts
                    .iter()
                    .find(|c| c.point.vout == vout)
                    .context("wrong payout")?;
                let key = Key::restore(store.existing(&crate::payments::withdrawal_key(i))?)?;
                ensure!(
                    key.address() == crate::pqsb::destination(&coin.output)?,
                    "unexpected payout key"
                );
                (key, coin)
            }
            Collector::Publisher(slot) => {
                ensure!(slot < paid.publisher.len(), "not a publisher slot");
                let key = Key::restore(store.existing(&format!("coin-{slot}"))?)?;
                let output = crate::pqsb::pay(key.address(), crate::settlement::SERVICE);
                let coin = paid
                    .publisher
                    .iter()
                    .find(|c| c.output == output)
                    .context("wrong publisher payment")?;
                (key, coin)
            }
        };
        let outputs = recipient(coin, to)?;
        Core.require_unspent(coin, view.checkpoint())?;
        if let Some(tx) = key.completed()? {
            crate::pqsb::verify_payment(coin, &tx, &outputs)?;
            return Ok(tx);
        }
        payouts::reserve_destination(seed, coin.point, &outputs[0].script_pubkey)?;
        key.sign(coin, outputs)
    }
}

pub(crate) fn owned(seed: &Backup, paid: &crate::index::PaymentHistory) -> Result<Vec<Coin>> {
    let wallet = crate::wallet::Wallet::from_backup(seed)?;
    crate::payments::recovered_payouts(&paid.ledger, &paid.transcript, &wallet, seed)?
        .iter()
        .map(|payout| {
            paid.payouts
                .iter()
                .find(|coin| coin.output == crate::pqsb::pay(payout.recipient, payout.sats))
                .cloned()
                .context("wrong bitcoin payout")
        })
        .collect()
}

/// Read an explicitly selected, still provisional wallet checkpoint.
pub fn pending(
    file: &Path,
    slot: usize,
    history: &Path,
    through: usize,
) -> Result<crate::PendingReview> {
    let index: Index = round::read(history)?;
    let tip = Core::current(&index)?;
    let result = Store::session("signet", file, |store| {
        Agent::resume(store, &format!("wallet-{slot}"))?.pending(index, tip, through)
    })?;
    ensure!(Core.chain_tip()? == tip, "signet tip changed");
    Ok(result)
}

pub(crate) fn review_pending(
    seed: &Backup,
    index: &Index,
    tip: Checkpoint,
    through: usize,
) -> Result<crate::PendingReview> {
    crate::payments::review_pending(&Core, seed, NET, index, tip, through)
}

/// Private inventory of this wallet's approved outputs, including spent
/// ones. An actual collection checks the selected output with Core again.
pub fn payouts(file: &Path, slot: usize, history: &Path, id: Txid) -> Result<PayoutInventory> {
    let index: Index = round::read(history)?;
    let tip = Core::current(&index)?;
    let coins = Store::session("signet", file, |store| {
        Agent::resume(store, &format!("wallet-{slot}"))?.payouts(index, tip, id)
    })?;
    ensure!(Core.chain_tip()? == tip, "signet tip changed");
    Ok(coins)
}

/// A collector can sweep only its own confirmed output, once. Dry-run the
/// signed transaction against the current UTXO set. Never relay here.
pub fn sweep(
    file: &Path,
    collector: Collector,
    history: &Path,
    id: Txid,
    address: &str,
    out: &Path,
    min_confirmations: NonZeroU32,
) -> Result<()> {
    ensure!(!out.try_exists()?, "choose a new transaction file");
    let index: Index = round::read(history)?;
    let tip = Core::current(&index)?;
    let script = address
        .parse::<Address<_>>()?
        .require_network(NET)?
        .script_pubkey();
    Store::session("signet", file, |store| {
        let wallet = Agent::resume(store, &collector.role())?;
        let tx = wallet.collect(
            index,
            tip,
            Sweep {
                id,
                collector,
                to: script,
                min_confirmations,
            },
        )?;
        Core.check(&[(&tx, fee(&tx.output))])?;
        ensure!(Core.chain_tip()? == tip, "signet tip changed");
        round::save(out, &[serialize_hex(&tx)])
    })
}

fn recipient(coin: &Coin, to: ScriptBuf) -> Result<Vec<TxOut>> {
    ensure!(
        to != coin.output.script_pubkey && (to.is_p2wpkh() || to.is_p2wsh() || to.is_p2tr()),
        "use a fresh signet segwit destination"
    );
    let mut output = TxOut {
        value: Amount::ZERO,
        script_pubkey: to,
    };
    let sats = coin
        .sats()
        .checked_sub(fee(std::slice::from_ref(&output)))
        .context("insufficient payout")?;
    output.value = Amount::from_sat(sats);
    ensure!(
        output.value >= output.script_pubkey.minimal_non_dust(),
        "dust payout"
    );
    Ok(vec![output])
}

/// A sponsor pays the participant's own script. Until the participant
/// commits to a share of the settlement they can reclaim their own funds.
/// No other participant's key or approval is involved.
pub fn reclaim(
    file: &Path,
    slot: usize,
    history: &Path,
    address: &str,
    out: &Path,
    max_new_drafts: NonZeroU32,
) -> Result<()> {
    ensure!(!out.try_exists()?, "choose a new transaction file");
    let invoices: Invoices = round::read(file)?;
    ensure!(invoices.network == NET, "wrong network");
    let request = invoices.deposits.get(slot).context("not a funder")?;
    let index: Index = round::read(history)?;
    let checkpoint = Core::current(&index)?;
    let verified = index.verify(NET, checkpoint)?;
    let id = verified.matching_deposit(&request.output()?, &hex::decode(&request.data)?)?;
    let coin = Coin::at(verified.transaction(id)?, 0)?;
    let to = address
        .parse::<Address<_>>()?
        .require_network(NET)?
        .script_pubkey();
    Store::session("signet", file, |store| {
        let wallet = Agent::resume(store, &format!("wallet-{slot}"))?;
        let transactions = wallet.reclaim(checkpoint, coin, to, max_new_drafts)?;
        let remaining = refund::remaining(&Core, &verified, &transactions)?;
        ensure!(
            !remaining.is_empty(),
            "no refund transactions left to relay"
        );
        ensure!(Core.chain_tip()? == checkpoint, "signet tip changed");
        round::save(
            out,
            &remaining.iter().map(serialize_hex).collect::<Vec<_>>(),
        )
    })
}

mod refund;

/// Only the signet deposit and reserve use these named key positions.
/// A prior parent has to be reused byte for byte. Never ask a key that
/// contributed to a joint payment for a second authorization.
pub(crate) fn reclaim_owned(
    store: &Store,
    tip: Checkpoint,
    coin: Coin,
    to: ScriptBuf,
    max_new_drafts: NonZeroU32,
) -> Result<Vec<Transaction>> {
    prepare_refund(&Core, store, tip, coin, to, max_new_drafts)
}

fn prepare_refund(
    node: &impl Policy,
    store: &Store,
    tip: Checkpoint,
    coin: Coin,
    to: ScriptBuf,
    max_new_drafts: NonZeroU32,
) -> Result<Vec<Transaction>> {
    use crate::pqsb::{destination, verify_inputs, verify_payment};
    let key = Key::restore(store.existing("coin-0")?)?;
    ensure!(
        key.address() == destination(&coin.output)?,
        "wrong deposit owner"
    );
    ensure!(
        to != coin.output.script_pubkey,
        "deposit key already in use"
    );
    let Some(parent) = key.completed()? else {
        refund::require_source(node, tip, &coin, None)?;
        return Ok(vec![key.sign(&coin, recipient(&coin, to)?)?]);
    };
    verify_payment(&coin, &parent, &parent.output)?;
    if parent.output.len() == 1 {
        ensure!(
            parent.output == recipient(&coin, to)?,
            "different refund already authorized"
        );
        return Ok(vec![parent]);
    }
    witness_parent(&parent)?;
    ensure!(
        parent.output.iter().all(|o| o.script_pubkey != to),
        "destination already used"
    );
    let reserve = Coin::at(&parent, 0)?;
    let key = Key::restore(store.existing("coin-1")?)?;
    ensure!(
        key.address() == destination(&reserve.output)?,
        "wrong reserve owner"
    );
    let outputs = recipient(&reserve, to)?;
    let refund = match key.completed()? {
        Some(tx) => {
            ensure!(
                tx.output == outputs,
                "already authorized a settlement or different refund"
            );
            tx
        }
        None => {
            let mut drafts = joint::prepare(
                store,
                std::slice::from_ref(&reserve),
                &outputs,
                max_new_drafts,
                |_, reserve, draft| {
                    refund::require_source(node, tip, &coin, Some(&parent))?;
                    key.prepare(reserve, draft)
                },
            )?;
            refund::require_source(node, tip, &coin, Some(&parent))?;
            let mut draft = drafts.remove(0);
            draft.input[0].witness = key.contribute(&reserve, &draft)?;
            draft
        }
    };
    verify_inputs(&[reserve], &refund, &outputs, Purpose::Joint)?;
    Ok(vec![parent, refund])
}

fn witness_parent(tx: &Transaction) -> Result<()> {
    ensure!(
        crate::witness::candidate(tx) && crate::witness::Layout::from_parent(tx).is_ok(),
        "unexpected authorized transaction"
    );
    Ok(())
}
