//! Fund a rolling pool. All offers refer to the same historical root.
//! Direct payments settle before the recipients come back online.
//! Only public blocks and the recipient's seed survive into withdrawal.
use super::{
    plan::{Exit, Order, Payment as Route, Plan, net_payout},
    recording::Recording,
    settlement::OwnerAction,
    *,
};
use crate::{
    chain, funded,
    participant::{Account, Invoice},
    program::Programs,
};
use bitcoin::{Address, Network};
use glyphteck_delivery::{
    local::encode,
    recovery::{Backup, Store},
};
use glyphteck_regtest::{Engine, RegtestNode as Node, round};
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Instant};

impl Exit {
    pub(super) fn resolve(self, invoices: &[receipt::Request]) -> Result<Exit<Invoice>> {
        Ok(match self {
            Exit::All => Exit::All,
            Exit::Sats(sats) => Exit::Sats(sats),
            Exit::WithPayment { sats, payment } => {
                let invoice = invoices.get(payment.recipient).context("missing invoice")?;
                Exit::WithPayment {
                    sats,
                    payment: Order {
                        recipient: invoice.note.clone(),
                        sats: payment.sats,
                    },
                }
            }
        })
    }
}

#[derive(Serialize, Deserialize)]
pub(crate) enum Task {
    Join(Vec<String>, Coin, u64),
    Invoice(Hash),
    Pay(Vec<String>, receipt::Request, u64),
    Direct(Vec<String>, Vec<(Invoice, u64)>),
    Receive(Vec<String>, Vec<u8>, u64),
    Withdraw(Vec<String>, Exit<Invoice>),
    Collect(Vec<String>),
    CheckBalance(Vec<String>),
}

impl Task {
    pub(crate) fn execute(self, store: &Store, saved: &Backup, wallet: Wallet) -> Result<Vec<u8>> {
        // Simulate importing only the original 32-byte research seed on a
        // fresh device. This profile uses stateless personal signatures.
        // No stock one-time signing record can be restored this way.
        let portable = || Backup::new(saved.reopen()?.recover()?.as_slice());
        match self {
            Self::Join(blocks, source, sats) => {
                encode(&funding::join(saved, &wallet, blocks, source, sats)?)
            }
            Self::Invoice(pool) => encode(&receipt::Request::new(&wallet, pool)),
            Self::Pay(blocks, receiver, amount) => {
                let node = Node::import(Engine::Proof, &blocks)?;
                drop(blocks);
                let (live, view) = stream::for_spend(&node, saved)?;
                node.stop()?;
                let book = live.book;
                let request = encode(&(book.tip().id, wallet.owner(), &receiver, amount))?;
                let payment = saved.reopen()?.remember("payment", &request, || {
                    receipt::send(&book, &wallet, &view, receiver, amount)
                })?;
                eprintln!("{} sealed authorization bytes", payment.len());
                encode(&payment)
            }
            Self::Direct(blocks, orders) => {
                let node = Node::import(Engine::Proof, &blocks)?;
                drop(blocks);
                let (mut live, view) = stream::for_spend(&node, saved)?;
                let (_, tx) = live.spend(
                    &node,
                    store,
                    &Programs::pinned()?.rolling,
                    &wallet,
                    &view,
                    OwnerAction::Pay(orders),
                )?;
                node.stop()?;
                encode(&tx)
            }
            Self::Receive(blocks, sealed, expected_sats) => {
                let node = Node::import(Engine::Proof, &blocks)?;
                drop(blocks);
                let (mut live, view) = stream::for_spend(&node, saved)?;
                let ready = receipt::receive(&live.book, &wallet, &view, &sealed, expected_sats)?;
                let (step, tx) = live.submit(
                    &node,
                    store,
                    &Programs::pinned()?.rolling,
                    &ready.certificate,
                )?;
                ensure!(
                    step.after == ready.after && node.unspent(live.backing()?)?,
                    "settled a different payment"
                );
                // The payment is already spent. Its original authorization
                // point remains a valid member of the selected branch.
                ensure!(
                    live.book.preview(&ready.certificate).is_err()
                        && live.book.tip().id == ready.after,
                    "duplicate payment advanced the live state"
                );
                node.stop()?;
                encode(&tx)
            }
            Self::Withdraw(blocks, exit) => encode(&withdraw(store, &portable()?, blocks, exit)?),
            Self::Collect(blocks) => encode(&collect(&portable()?, blocks)?),
            Self::CheckBalance(blocks) => {
                // Preflight the first step of a solo exit after the trial.
                // Never require the payee to participate in the payment.
                let fresh = portable()?;
                let wallet = Wallet::recover(&fresh)?;
                let node = Node::import(Engine::Proof, &blocks)?;
                drop(blocks);
                let (live, view) = stream::for_spend(&node, &fresh)?;
                let balance = view.sats()?;
                let payout = net_payout(balance, view.notes())?;
                let intent = if view.notes() > 2 {
                    OwnerAction::Merge
                } else {
                    OwnerAction::Withdraw(payout)
                };
                live.prepare_owner(&wallet, &view, intent)?;
                node.stop()?;
                encode(&(balance, view.notes()))
            }
        }
    }
}

/// Each sender funds their own credit from an independent coinbase.
fn open(store: &Store, plan: &Plan) -> Result<Node> {
    let mut addresses = Vec::new();
    for i in 0..plan.payments.len() {
        let account = Account::new(store, &format!("sender-{i}"))?;
        let key = account.payout(funding::entry_key())?;
        addresses.push(Address::from_script(
            &key.output(funded::SUBSIDY).script_pubkey,
            Network::Regtest,
        )?);
    }
    let node = Node::matured(Engine::Proof, store, &addresses)?;
    for (i, row) in plan.payments.iter().enumerate() {
        let block = node.block(u32::try_from(i + 1)?)?;
        let coin = Coin::at(&block.txdata[0], 0)?;
        let tx: Transaction = Account::resume(store, &format!("sender-{i}"))?.independent(
            Task::Join(node.blocks(node.height()?)?, coin, row.deposit_sats),
        )?;
        let fee = if i == 0 {
            chain::owner_fee(&tx)
        } else {
            state_fee(true)
        };
        chain::mine(&node, &tx, node.height()? + 1, fee)?;
    }
    Ok(node)
}

fn generate(store: &Store, plan: &Plan, costs: &Budget) -> Result<Recording> {
    store.remember("plan", &encode(plan)?, || Ok(()))?;
    let node = open(store, plan)?;
    let history = funding::read(&node, node.height()?, |_| Ok(()))?;
    ensure!(history.deposits == plan.payments.len() as u64 && history.updates == 0);
    let mut live = history.live;
    let pool = live.book.tip().pool()?.id;
    let mut invoices: Vec<receipt::Request> = Vec::new();
    for id in 0..costs.recipients.len() {
        let receiver = Account::new(store, &format!("receiver-{id}"))?;
        invoices.push(receiver.independent(Task::Invoice(pool))?);
    }

    // At this point every receiver process has exited. Each sender can
    // independently issue a private offer from the same confirmed prefix.
    let first = live.book.tip().id;
    let position = live
        .book
        .state()?
        .history
        .latest()
        .context("missing first anchor")?;
    let funding = node.blocks(node.height()?)?;
    let mut offers = Vec::new();
    for (i, row) in plan.payments.iter().enumerate() {
        if let Route::Offer(order) = &row.payment {
            let payer = Account::resume(store, &format!("sender-{i}"))?;
            let packet: Vec<u8> = payer.independent(Task::Pay(
                funding.clone(),
                invoices[order.recipient].clone(),
                order.sats,
            ))?;
            offers.push((packet, *order));
        }
    }
    drop(funding);

    // A sender with the live witness can pay addresses directly. The
    // recipients need no private handoff and perform no proving to receive.
    for (i, row) in plan.payments.iter().enumerate() {
        if let Route::Direct(orders) = &row.payment {
            let targets = orders
                .iter()
                .map(|order| (invoices[order.recipient].note.clone(), order.sats))
                .collect();
            let tx: Transaction = Account::resume(store, &format!("sender-{i}"))?
                .independent(Task::Direct(node.blocks(node.height()?)?, targets))?;
            confirm_payment(&node, &mut live, &tx)?;
        }
    }
    if plan.wait_blocks > 0 {
        node.mine_empty(plan.wait_blocks)?;
    }

    // All sender wallets are gone. A fresh recipient opens one packet
    // at a time and proves only its own settlement.
    for (sealed, order) in offers {
        let tx: Transaction =
            Account::resume(store, &format!("receiver-{}", order.recipient))?.independent(
                Task::Receive(node.blocks(node.height()?)?, sealed, order.sats),
            )?;
        confirm_payment(&node, &mut live, &tx)?;
    }
    live.book.anchor(position, first)?;
    let mut blocks = node.blocks(node.height()?)?;
    node.stop()?;
    drop(live);

    // Each visit starts from a seed and the new confirmed prefix. The
    // same owner can return after an unrelated withdrawal and spend change.
    for (request, debit) in plan.withdrawals.iter().zip(&costs.withdrawals) {
        let role = format!("receiver-{}", request.recipient);
        let amount = request.amount.resolve(&invoices)?;
        let (exit, received, withdrawn): (Vec<String>, u64, u64) =
            Account::resume(store, &role)?.independent(Task::Withdraw(blocks, amount))?;
        let (collected, retained): (Vec<String>, u64) =
            Account::resume(store, &role)?.independent(Task::Collect(exit))?;
        blocks = collected;
        ensure!(
            received == debit.available_sats
                && withdrawn == debit.withdrawal_sats
                && retained == debit.retained_sats,
            "wrong private balance or withdrawal"
        );
    }
    for (id, credit) in costs.recipients.iter().enumerate() {
        if credit.retained_sats > 0 {
            let remaining: (u64, usize) = Account::resume(store, &format!("receiver-{id}"))?
                .independent(Task::CheckBalance(blocks.clone()))?;
            ensure!(
                remaining == (credit.retained_sats, credit.retained_notes),
                "private balance missing after another exit"
            );
        }
    }
    Ok(Recording { blocks })
}

fn confirm_payment(node: &Node, live: &mut settlement::Live, tx: &Transaction) -> Result<()> {
    chain::mine(node, tx, node.height()? + 1, PROOF_FEE)?;
    live.confirm(tx, None)?;
    ensure!(
        live.book.tip().payouts.is_empty(),
        "unexpected payment disclosure"
    );
    Ok(())
}

fn withdraw(
    store: &Store,
    saved: &Backup,
    prefix: Vec<String>,
    exit: Exit<Invoice>,
) -> Result<(Vec<String>, u64, u64)> {
    let recipient = Wallet::recover(saved)?;
    let apps = Programs::pinned()?;
    let start = Instant::now();
    let node = Node::import(Engine::Proof, &prefix)?;
    drop(prefix);
    let (mut live, mut view) = stream::for_spend(&node, saved)?;
    let received = view.sats()?;
    let (payout, change, mut payment) = exit.amounts(received, view.notes())?;
    eprintln!(
        "{} live notes   {} wallet path bytes   {} full index bytes   {:.3}s fresh node and wallet recovery",
        view.notes(),
        view.path_bytes()?,
        borsh::object_length(live.book.tip().pool()?)?,
        start.elapsed().as_secs_f64()
    );
    let coin = loop {
        let before = live.book.tip().id;
        let intent = if view.notes() > 2 {
            OwnerAction::Merge
        } else {
            OwnerAction::withdrawal(payout, payment.take())
        };
        let (step, tx) = live.spend(&node, store, &apps.rolling, &recipient, &view, intent)?;
        let next = step.follow(before, &recipient, &view)?;
        if view.notes() <= 2 {
            ensure!(
                next.as_ref().map_or(Ok(0), WalletWitness::sats)? == change
                    && next.as_ref().map_or(0, WalletWitness::notes) == usize::from(change > 0),
                "incorrect private change"
            );
            break live.withdrawal(&tx)?;
        }
        let merged = next.context("merge closed pool")?;
        ensure!(merged.notes() + 1 == view.notes() && merged.sats()? + PROOF_FEE == view.sats()?);
        view = merged;
    };
    ensure!(
        coin.sats() == payout && node.unspent(&coin)?,
        "wrong or missing payout"
    );
    let blocks = node.blocks(node.height()?)?;
    node.stop()?;
    Ok((blocks, received, payout))
}

fn collect(saved: &Backup, blocks: Vec<String>) -> Result<(Vec<String>, u64)> {
    let node = Node::import(Engine::Proof, &blocks)?;
    drop(blocks);
    let started = Instant::now();
    let after = super::wallet_at(&node, node.tip()?, saved)?;
    let retained = after.sats()?;
    ensure!(
        after.notes() == usize::from(retained > 0),
        "unexpected note count after withdrawal"
    );
    // Every earlier visit in this experiment ended in a confirmed sweep.
    // The general wallet keeps the full list, including spent payouts.
    let (payout, previous) = after.withdrawals.split_last().context("missing payout")?;
    for earlier in previous {
        ensure!(!node.unspent(earlier.coin())?, "uncollected earlier payout");
    }
    let sweep = payout.sweep(&node, saved)?;
    eprintln!(
        "{:.3}s to rediscover and sign the withdrawal from the owner backup",
        started.elapsed().as_secs_f64()
    );
    chain::mine(&node, &sweep, node.height()? + 1, chain::owner_fee(&sweep))?;
    ensure!(!node.unspent(payout.coin())? && node.unspent(&Coin::at(&sweep, 0)?)?);
    ensure!(payout.sweep(&node, saved).is_err(), "collected twice");
    // The personal spend is outside pool state. Scanning through it
    // must still find the earlier payout without treating it as money.
    let mut scan = WalletScan::new(saved)?;
    let end = visit(&node, node.tip()?, |item| scan.push(item))?;
    if after.witness.is_some() {
        let cache = scan.checkpoint(saved, &end)?;
        drop(scan);
        let start = Instant::now();
        scan = WalletScan::resume(saved, &end, &cache)?;
        eprintln!(
            "{} encrypted bytes   {:.3} ms to restore private change and payout history",
            cache.len(),
            start.elapsed().as_secs_f64() * 1000.0
        );
    } else {
        ensure!(scan.checkpoint(saved, &end).is_err(), "closed pool cache");
    }
    let checked = scan.finish(&end)?;
    ensure!(
        checked.notes() == after.notes()
            && checked.sats()? == retained
            && checked
                .withdrawals
                .iter()
                .map(Withdrawal::coin)
                .eq(after.withdrawals.iter().map(Withdrawal::coin))
    );
    let blocks = node.blocks(node.height()?)?;
    node.stop()?;
    Ok((blocks, retained))
}

pub fn create(plan: &Path, output: &Path) -> Result<()> {
    let instructions: Plan = round::read(plan)?;
    let costs = instructions.budget()?;
    round::create(
        "independent",
        output,
        |store| generate(store, &instructions, &costs),
        |recording| recording.verify_budget(&costs),
    )
}

pub fn replay(path: &Path) -> Result<()> {
    round::read::<Recording>(path)?.replay()
}
