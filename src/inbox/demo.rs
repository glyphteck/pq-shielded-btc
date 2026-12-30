//! The sender receives fresh addresses. Each recipient can disappear for
//! the entire payment and find it later from its own backup and blocks.
use super::*;
use crate::{
    participant::Agent,
    pqsb::{Key, Purpose},
    settlement::{read_sweep, sweep},
};
use bitcoin::blockdata::constants::COINBASE_MATURITY;
use glyphteck_delivery::recovery::{Backup, Store};
use glyphteck_regtest::{Engine, round};
use std::{path::Path, time::Instant};

#[derive(Serialize, Deserialize)]
pub(crate) enum Task {
    Addresses(usize),
    Pay(Vec<Order>),
    Collect(Vec<String>),
}

fn issue(store: &Store, label: &str) -> Result<Key> {
    Key::issue(store, label, Purpose::Individual)
}

impl Task {
    pub(crate) fn execute(self, store: &Store, seed: &Backup) -> Result<Vec<u8>> {
        match self {
            Self::Addresses(n) => {
                ensure!((1..=MAX_BATCH_SPENDS).contains(&n));
                let wallet = Wallet::from_backup(seed)?;
                let mut destinations = Vec::new();
                for i in 0..n {
                    destinations.push(issue(store, &format!("payout-{i}"))?.address());
                }
                let saved = seed
                    .reopen()?
                    .remember("payouts", b"inbox/v1", || Ok(destinations.clone()))?;
                ensure!(saved == destinations, "different payout keys");
                let addresses: Vec<_> = saved
                    .into_iter()
                    .map(|d| Address::new(&wallet, d))
                    .collect();
                encode(&addresses)
            }
            Self::Pay(orders) => {
                let owner = issue(store, "source")?;
                let address = bitcoin::Address::p2wsh(&owner.script, Network::Regtest);
                let node = Node::matured(Engine::Stock, store, &[address])?;
                let coin = Coin::at(&node.block(1)?.txdata[0], 0)?;
                let change = issue(store, "change")?.address();
                let request = Zeroizing::new(encode(&(&orders, &coin, change))?);
                // Retrying even after a crash must reproduce the same ciphertext
                // and transaction before invoking the single-use signer.
                let outputs =
                    store.remember("outputs", &request, || outputs(&coin, &orders, change))?;
                let payment = owner.sign(&coin, outputs)?;
                let fee = check(&coin, &payment, &mut LockSet::default())?;
                let height = node.height()? + 1;
                node.broadcast_and_mine(&payment, height, fee)?;
                let blocks = node.blocks(height)?;
                node.stop()?;
                encode(&blocks)
            }
            Self::Collect(blocks) => {
                let node = Node::import(Engine::Stock, &blocks)?;
                drop(blocks);
                let payouts: Vec<Destination> = seed
                    .reopen()?
                    .recall("payouts", b"inbox/v1")?
                    .context("missing payout keys")?;
                let wallet = Wallet::from_backup(seed)?;
                let start = Instant::now();
                let mut pending = Payment::scan(&node, &payouts)?;
                ensure!(pending.len() == payouts.len(), "missing payments");
                let mut statements = Vec::new();
                let mut minimum = MAX_BATCH_SPENDS;
                for address in &payouts {
                    let payment = &pending[address];
                    minimum = minimum.min(payment.minimum_other_payouts(&payouts)?);
                    let lines = payment.itemization(&wallet)?;
                    statements.push(lines);
                }
                let first = pending.values().next().context("missing payout")?;
                eprintln!(
                    "{} outputs   at least {minimum} other matching payouts after allowing for change   {} confirmations   {} matching blocks fetched   {:?} scan and local verification",
                    pending.len(),
                    first.confirmations,
                    first.fetched_blocks,
                    start.elapsed()
                );
                // One input per spend. Confirming a subset must leave all
                // remaining outputs discoverable from the same local backup.
                let mut results = Vec::new();
                for (i, address) in payouts.iter().enumerate() {
                    let coin = pending.remove(address).context("missing payment")?.output;
                    let key = Key::restore(store.existing(&format!("payout-{i}"))?)?;
                    ensure!(key.address() == *address);
                    let next = issue(store, &format!("collected-{i}"))?.address();
                    let tx = key.sign(&coin, sweep(&coin, next)?)?;
                    let fee = read_sweep(&coin, &tx)?;
                    node.broadcast_and_mine(&tx, node.height()? + 1, fee)?;
                    ensure!(node.unspent(&Coin::at(&tx, 0)?)?);
                    let remaining = Payment::scan(&node, &payouts)?;
                    ensure!(
                        remaining.len() == pending.len()
                            && pending.iter().all(|(k, p)| remaining
                                .get(k)
                                .is_some_and(|found| found.coin() == p.coin())),
                        "unexpected unspent addresses"
                    );
                    results.push((tx, fee, &*statements[i]));
                }
                node.stop()?;
                // Only the disposable driver gets the private result to
                // compare it against the original local instructions.
                encode(&results)
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    recipients: Vec<Recipient>,
    minimum_other_outputs: usize,
    wait_blocks: u32,
}

impl Plan {
    fn budget(&self) -> Result<Budget> {
        ensure!(
            self.wait_blocks <= round::LIMIT as u32 / 1024,
            "recording too long"
        );
        Budget::new(
            crate::plan::SUBSIDY,
            &self.recipients,
            self.minimum_other_outputs,
        )
    }
}

pub fn quote(plan: &Path) -> Result<Budget> {
    round::read::<Plan>(plan)?.budget()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recording {
    blocks: Vec<String>,
}

impl Recording {
    /// First verify the common payment. The last block collects each
    /// recipient output in a separate transaction. The remaining output
    /// becomes recognizable as change in this particular demonstration.
    fn replay(&self) -> Result<Budget> {
        let node = Node::import(Engine::Stock, &self.blocks)?;
        let end = node.height()?;
        let paid = COINBASE_MATURITY + 2;
        ensure!(
            end > paid && node.blocks(end)? == self.blocks,
            "unexpected recording"
        );
        let source = Coin::at(&node.block(1)?.txdata[0], 0)?;
        for (height, count) in (1..end).zip(node.transaction_counts(end - 1)?) {
            ensure!(
                count == if height == paid { 2 } else { 1 },
                "unexpected transaction count"
            );
        }
        let tx = &node.block(paid)?.txdata[1];
        let mut locks = LockSet::default();
        let payment_fee = check(&source, tx, &mut locks)?;
        let (spendable, bytes) = fields(tx)?;
        let mut unused = (0..spendable.len()).collect::<HashSet<usize>>();
        let mut scripts = HashSet::from([destination(&source.output)?]);
        for output in spendable {
            ensure!(scripts.insert(destination(output)?), "reused script");
        }
        let last = node.block(end)?;
        let spends = &last.txdata[1..];
        ensure!(
            spends.len() + 1 == spendable.len(),
            "wrong collection count"
        );
        let mut pairs = Vec::new();
        let mut spend_fee = 0u64;
        let mut spend_bytes = 0usize;
        let mut paid_sats = 0u64;
        let mut collected_sats = 0u64;
        for spend in spends {
            let [input] = spend.input.as_slice() else {
                anyhow::bail!("collection requires an independent input")
            };
            let index = usize::try_from(input.previous_output.vout)?;
            ensure!(unused.remove(&index), "missing or repeated payout");
            let payment = Coin::at(tx, index)?;
            spend_fee += read_sweep(&payment, spend)?;
            spend_bytes += spend.vsize();
            let collected = Coin::at(spend, 0)?;
            ensure!(
                scripts.insert(destination(&collected.output)?),
                "reused collection script"
            );
            ensure!(
                locks.check(input.witness.last().context("missing payout script")?)?
                    == destination(&payment.output)?
            );
            ensure!(node.unspent(&collected)? && !node.unspent(&payment)?);
            paid_sats += payment.sats();
            collected_sats += collected.sats();
            pairs.push((payment, collected));
        }
        let change = Coin::at(tx, unused.into_iter().next().context("missing change")?)?;
        ensure!(node.unspent(&change)? && paid_sats == collected_sats + spend_fee);
        node.check_rollback(end, |short| {
            for (payment, collected) in &pairs {
                ensure!(short.unspent(payment)? && !short.unspent(collected)?);
                let start = Instant::now();
                let found = Payment::find(short, destination(&payment.output)?)?;
                ensure!(&found.output == payment && found.confirmations == end - paid);
                println!(
                    "{} confirmations   {} matching blocks fetched   {:?} public scan and verification",
                    found.confirmations, found.fetched_blocks, start.elapsed()
                );
            }
            Ok(())
        })?;
        node.check_rollback(paid, |short| {
            ensure!(short.unspent(&source)? && !short.unspent(&change)?);
            for (payment, collected) in &pairs {
                ensure!(!short.unspent(payment)? && !short.unspent(collected)?);
            }
            Ok(())
        })?;
        for (payment, collected) in &pairs {
            ensure!(node.unspent(collected)? && !node.unspent(payment)?);
        }
        node.stop()?;
        println!(
            "{} separate spends   {paid_sats} public sats   {} intervening blocks   {} sealed bytes   {} + {spend_bytes} vB   {payment_fee} + {spend_fee} miner sats   {collected_sats} collected sats",
            pairs.len(),
            end - paid - 1,
            bytes.len(),
            tx.vsize(),
        );
        let mut payouts_sats: Vec<_> = pairs.iter().map(|(payment, _)| payment.sats()).collect();
        payouts_sats.sort_unstable();
        Ok(Budget {
            payouts_sats,
            sealed_bytes: bytes.len(),
            payment_fee_sats: payment_fee,
            collection_fees_sats: spend_fee,
            collected_sats,
            change_sats: change.sats(),
        })
    }
}

pub fn create(plan: &Path, output: &Path) -> Result<()> {
    let plan: Plan = round::read(plan)?;
    let expected = plan.budget()?;
    round::create(
        "inbox",
        output,
        |store| {
            store.remember("plan", &encode(&plan)?, || Ok(()))?;
            let mut orders = Vec::new();
            for (i, person) in plan.recipients.iter().enumerate() {
                let addresses: Vec<Address> = Agent::start(store, &format!("receiver-{i}"))?
                    .inbox(Task::Addresses(person.outputs.len()))?;
                ensure!(
                    addresses.len() == person.outputs.len(),
                    "wrong address count"
                );
                for (address, lines) in addresses.into_iter().zip(&person.outputs) {
                    orders.push(Order {
                        address,
                        payments_sats: lines.clone(),
                    });
                }
            }
            let prefix: Vec<String> = Agent::start(store, "sender")?.inbox(Task::Pay(orders))?;
            // No wallet is running while the chain advances.
            let node = Node::import(Engine::Stock, &prefix)?;
            if plan.wait_blocks > 0 {
                node.mine_empty(plan.wait_blocks)?;
            }
            let history = node.blocks(node.height()?)?;
            // Each isolated receiver starts with the identical chain,
            // finds its payment and proves it can collect alone. No one
            // is given any of the other recipients' collection transactions.
            let mut spends = Vec::new();
            for (i, person) in plan.recipients.iter().enumerate() {
                let collected: Vec<(Transaction, u64, Vec<u64>)> =
                    Agent::resume(store, &format!("receiver-{i}"))?
                        .inbox(Task::Collect(history.clone()))?;
                ensure!(collected.len() == person.outputs.len());
                for ((spend, fee, lines), expected) in collected.into_iter().zip(&person.outputs) {
                    ensure!(&lines == expected, "wrong itemization");
                    spends.push((spend, fee));
                }
            }
            // Do not encode wallet registration order in relay order.
            spends.sort_unstable_by_key(|(tx, _)| tx.input[0].previous_output);
            for (spend, fee) in spends {
                node.admit(&spend, fee)?;
            }
            node.mine_empty(1)?;
            let blocks = node.blocks(node.height()?)?;
            node.stop()?;
            Ok(Recording { blocks })
        },
        |round| {
            ensure!(round.replay()? == expected, "payment differs from quote");
            Ok(())
        },
    )
}

pub fn replay(path: &Path) -> Result<()> {
    round::read::<Recording>(path)?.replay()?;
    Ok(())
}
