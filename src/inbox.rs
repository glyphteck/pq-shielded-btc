//! Each one-use P2WSH address receives one independently spendable output.
//! A recipient may use several addresses. The amounts of individual outputs,
//! the transaction graph and the data output are public. The grouping and
//! itemizations stay with the parties unless subsequent activity links them.
use crate::{
    index::{
        Checkpoint,
        discovery::{Fetch, History, Point},
    },
    ledger::{MAX_BATCH_SPENDS, hash_domain},
    pqsb::{Destination, LockSet, destination, pay, verify_payment},
    settlement::{check_collection, funded, invoice_total},
    wallet::Wallet,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Block, Network, Script, Transaction, TxOut, bip158::BlockFilter, block::Header};
use glyphteck_delivery::{
    local::{encode, packet, unpack},
    open_parcel, parse_public_key, public_key, seal_parcel,
};
use glyphteck_regtest::{Coin, RegtestNode as Node, read_data};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    num::NonZeroUsize,
    sync::Arc,
};
use zeroize::{Zeroize, Zeroizing};

mod demo;
pub(crate) use demo::Task;
pub use demo::{create, quote, replay};

// Four length bytes, one postcard count and at most eight varint
// bytes per line at bitcoin's maximum monetary value.
const PLAIN: usize = 4 + 1 + 8 * MAX_BATCH_SPENDS;
const SEALED: usize = PLAIN
    + glyphteck_delivery::MLKEM768_CT_LEN
    + glyphteck_delivery::NONCE
    + glyphteck_delivery::MAC;

/// Authenticate this address with the intended recipient before paying.
/// A fresh payout script derives a distinct delivery key from the wallet.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    payout: Destination,
    inbox: Vec<u8>,
}

/// A sender's private instructions for one output. The bitcoin output
/// carries the sum. No order list or delivery public key goes on chain.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Order {
    pub address: Address,
    pub payments_sats: Vec<u64>,
}

/// One private list of charges per fresh address. Each address receives
/// its own coin. A recipient can keep those coins separate when spending.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipient {
    pub outputs: Vec<Vec<u64>>,
}

impl Drop for Recipient {
    fn drop(&mut self) {
        self.outputs.zeroize();
    }
}

/// Check before releasing any addresses or signing. Count only payouts
/// of the same value outside this recipient's entire allocation. Matching
/// outputs need not represent independent people. Change never counts.
/// Return only the public denominations, without an allocation order.
pub fn check_allocations(
    recipients: &[Recipient],
    minimum_other_outputs: usize,
) -> Result<Vec<u64>> {
    let mut amounts = Vec::new();
    let mut total = 0u64;
    ensure!(!recipients.is_empty(), "no recipients");
    for (owner, recipient) in recipients.iter().enumerate() {
        ensure!(!recipient.outputs.is_empty(), "missing payout");
        for lines in &recipient.outputs {
            ensure!(amounts.len() < MAX_BATCH_SPENDS, "too many payouts");
            let sats = invoice_total(lines)?;
            total = total.checked_add(sats).context("payment overflow")?;
            ensure!(
                total <= bitcoin::Amount::MAX_MONEY.to_sat(),
                "excessive payouts"
            );
            amounts.push((owner, sats));
        }
    }
    for (owner, sats) in &amounts {
        let matching = amounts
            .iter()
            .filter(|(i, value)| i != owner && value == sats)
            .count();
        ensure!(
            matching >= minimum_other_outputs,
            "too few matching payouts outside this recipient"
        );
    }
    let mut payouts: Vec<_> = amounts.into_iter().map(|(_, value)| value).collect();
    payouts.sort_unstable();
    Ok(payouts)
}

/// Bitcoin values for the common transaction and one solo spend per coin.
/// The number and allocation of invoice lines are deliberately omitted.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Budget {
    pub payouts_sats: Vec<u64>,
    pub sealed_bytes: usize,
    pub payment_fee_sats: u64,
    pub collection_fees_sats: u64,
    pub collected_sats: u64,
    pub change_sats: u64,
}

fn fund(input: u64, payouts: Vec<TxOut>, change: Destination) -> Result<Vec<TxOut>> {
    let count = payouts.len();
    let txouts = funded(input, payouts, change, Some(vec![0; count * SEALED]))?;
    check_collection(txouts[count].value.to_sat()).context("uncollectable change")?;
    Ok(txouts)
}

impl Budget {
    /// Price from actual script widths, without generating addresses.
    pub fn new(
        source_sats: u64,
        recipients: &[Recipient],
        minimum_other_outputs: usize,
    ) -> Result<Self> {
        ensure!(
            source_sats <= bitcoin::Amount::MAX_MONEY.to_sat(),
            "excessive source"
        );
        let payouts_sats = check_allocations(recipients, minimum_other_outputs)?;
        let count = payouts_sats.len();
        let fixed = payouts_sats
            .iter()
            .map(|&sats| pay([0; 32], sats))
            .collect();
        let outputs = fund(source_sats, fixed, [0; 32])?;
        let collection_fees_sats = crate::settlement::collection_fee() * count as u64;
        Ok(Self {
            sealed_bytes: count * SEALED,
            payment_fee_sats: crate::pqsb::fee(&outputs),
            collection_fees_sats,
            collected_sats: payouts_sats.iter().sum::<u64>() - collection_fees_sats,
            change_sats: outputs[count].value.to_sat(),
            payouts_sats,
        })
    }
}

impl Drop for Order {
    fn drop(&mut self) {
        self.payments_sats.zeroize();
    }
}

/// Sort all spendable outputs by their one-use script, including change.
/// The independently sorted, fixed-width encrypted statements have no
/// public destination tag. Totals and future spending patterns can still
/// reveal the payment and change roles.
pub fn outputs(source: &Coin, orders: &[Order], change: Destination) -> Result<Vec<TxOut>> {
    ensure!(
        (1..=MAX_BATCH_SPENDS).contains(&orders.len()),
        "wrong number of payouts"
    );
    let mut keys = HashSet::new();
    let mut payouts = Vec::new();
    for order in orders {
        ensure!(keys.insert(&order.address.inbox), "reused inbox");
        payouts.push(pay(
            order.address.payout,
            invoice_total(&order.payments_sats)?,
        ));
    }
    let mut txouts = fund(source.sats(), payouts, change)?;
    let (data, spendable) = txouts.split_last_mut().context("missing statements")?;
    spendable.sort_unstable_by(|a, b| a.script_pubkey.cmp(&b.script_pubkey));
    check_outputs(source, spendable)?;
    let mut frames = Vec::new();
    for order in orders {
        let address = &order.address;
        let body = seal_parcel(
            &parse_public_key(&address.inbox)?,
            &address.context(source, spendable)?,
            Zeroizing::new(packet(&order.payments_sats, PLAIN)?),
        )?;
        ensure!(body.len() == SEALED);
        frames.push(body);
    }
    frames.sort_unstable();
    *data = crate::settlement::data(frames.concat())?;
    Ok(txouts)
}

/// A locally verified payment. Its spendable value is the actual bitcoin
/// output. The one-use signing key can collect it even if the seed used
/// for encrypted delivery is unavailable.
pub struct Payment {
    output: Coin,
    pub confirmations: u32,
    pub fetched_blocks: usize,
    source: Coin,
    tx: Arc<Transaction>,
}

impl Address {
    pub fn new(wallet: &Wallet, payout: Destination) -> Self {
        Self {
            payout,
            inbox: public_key(&wallet.for_payout(payout).cold_encap_key()),
        }
    }

    fn context(&self, source: &Coin, spendable: &[TxOut]) -> Result<[u8; 32]> {
        Ok(hash_domain(
            b"inbox/statement/v1",
            &[&encode(&(self, source, spendable))?],
        ))
    }

    fn open(
        &self,
        wallet: &Wallet,
        source: &Coin,
        tx: &Transaction,
    ) -> Result<Zeroizing<Vec<u64>>> {
        let (spendable, body) = fields(tx)?;
        check_outputs(source, spendable)?;
        let script = pay(self.payout, 0).script_pubkey;
        let payout = spendable
            .iter()
            .find(|o| o.script_pubkey == script)
            .context("different recipient")?;
        let total = payout.value.to_sat();
        let key = wallet.for_payout(self.payout).cold_decap_key();
        let context = self.context(source, spendable)?;
        let mut messages = body
            .chunks_exact(SEALED)
            .filter_map(|frame| open_parcel(&key, &context, frame));
        let plain = messages.next().context("unreadable statement")?;
        ensure!(messages.next().is_none(), "duplicate statement");
        let lines = Zeroizing::new(unpack::<Vec<u64>>(&*plain)?);
        ensure!(invoice_total(&lines)? == total, "wrong statement total");
        Ok(lines)
    }
}

impl Payment {
    pub fn coin(&self) -> &Coin {
        &self.output
    }

    /// Count matching coins conservatively using only the transaction
    /// and all scripts registered by this recipient, including spent ones.
    /// Any one outside match could be the sender's change. This counts
    /// other payout scripts under the agreed layout, never other people.
    pub fn minimum_other_payouts(&self, own: &[Destination]) -> Result<usize> {
        ensure!(
            own.contains(&destination(&self.output.output)?),
            "missing own payout"
        );
        let (outputs, _) = fields(&self.tx)?;
        let mut matches = 0usize;
        for output in outputs {
            if output.value == self.output.output.value && !own.contains(&destination(output)?) {
                matches += 1;
            }
        }
        Ok(matches.saturating_sub(1))
    }

    /// Private information from the payer. The lines are not transferable
    /// notes and never determine how much bitcoin the recipient controls.
    pub fn itemization(&self, wallet: &Wallet) -> Result<Zeroizing<Vec<u64>>> {
        Address::new(wallet, destination(&self.output.output)?).open(wallet, &self.source, &self.tx)
    }

    /// Scan the validated local regtest chain without a transaction ID,
    /// payment packet, sender or time limit. A filter match alone never
    /// proves eligibility. Check inclusion, the funding coin and the UTXO.
    pub fn find(node: &Node, payout: Destination) -> Result<Self> {
        Self::scan(node, &[payout])?
            .remove(&payout)
            .context("missing or spent one-time destination")
    }

    /// Use a local validating node for checkpoints and block data. Only
    /// block heights and hashes are requested, never addresses or coins.
    pub fn scan(node: &Node, payouts: &[Destination]) -> Result<BTreeMap<Destination, Self>> {
        let (height, hash) = node.tip()?;
        let genesis = node.header(0)?.block_hash();
        let before = Point {
            chain: Checkpoint {
                height: 0,
                hash: genesis,
            },
            filter: node.basic_filter(genesis)?.1,
        };
        let tip = Point {
            chain: Checkpoint { height, hash },
            filter: node.basic_filter(hash)?.1,
        };
        let found = Self::discover(
            payouts,
            before,
            tip,
            &node.basic_frames(1, height)?,
            Fetch::Pages(NonZeroUsize::MIN),
            |c| node.block(c.height),
        )?;
        ensure!(node.tip()? == (height, hash), "changed scan checkpoint");
        Ok(found)
    }

    /// Verify a complete interval from regtest genesis. Obtain both chain
    /// and filter checkpoints independently of an untrusted block source.
    /// The same caller can serve a local archive with no running node.
    /// Filters point to candidate pages only. Verify both the payment
    /// and the actual previous output. A later spend removes the coin.
    pub fn discover(
        payouts: &[Destination],
        before: Point,
        tip: Point,
        frames: &[(Header, BlockFilter)],
        policy: Fetch,
        mut fetch: impl FnMut(Checkpoint) -> Result<Block>,
    ) -> Result<BTreeMap<Destination, Self>> {
        ensure!(before.chain.height == 0, "incomplete scan interval");
        ensure!(
            !payouts.is_empty() && payouts.iter().collect::<HashSet<_>>().len() == payouts.len(),
            "empty or repeated scan destination"
        );
        let scripts = payouts.iter().map(|&d| pay(d, 0).script_pubkey);
        let mut history = History::new(Network::Regtest, before, scripts)?;
        let scan = history.scan(tip, frames, policy)?;
        let mut fetched_blocks = scan.requests().len();
        scan.read(&mut fetch)?;
        let record = history.index().verify(Network::Regtest, tip.chain)?;
        let mut seen = HashSet::new();
        let mut pending = BTreeMap::<_, Vec<_>>::new();
        for output in history.outputs().values() {
            let key = destination(&output.output)?;
            ensure!(seen.insert(key), "reused one-time destination");
            if !history.spends().contains_key(&output.point) {
                pending
                    .entry(output.point.txid)
                    .or_default()
                    .push((key, output));
            }
        }
        // A revealed script identifies the filter to search. It does not
        // authenticate a source amount. Only the referenced transaction
        // can do that. Collect all sources together, including coinbases.
        let mut required = BTreeMap::<_, Vec<_>>::new();
        let mut scripts = Vec::new();
        for &id in pending.keys() {
            let [input] = record.transaction(id)?.input.as_slice() else {
                anyhow::bail!("expected one funding source")
            };
            let lock = input.witness.last().context("missing source script")?;
            scripts.push(Script::from_bytes(lock).to_p2wsh());
            let point = input.previous_output;
            required.entry(point.txid).or_default().push(point.vout);
        }
        // A full archive always gets the same two sequential reads, even
        // after every payment was collected. A filtered scan can end early.
        if scripts.is_empty() {
            if policy != Fetch::All {
                return Ok(BTreeMap::new());
            }
            scripts.extend(payouts.iter().map(|&d| pay(d, 0).script_pubkey));
        }
        let mut origins = History::new(Network::Regtest, before, scripts)?;
        let scan = origins.scan(tip, frames, policy)?;
        fetched_blocks += scan.requests().len();
        let mut sources = BTreeMap::new();
        scan.read(|point| {
            let block = fetch(point)?;
            for tx in &block.txdata {
                if let Some(outputs) = required.remove(&tx.compute_txid()) {
                    for index in outputs {
                        let coin = Coin::at(tx, index as usize)?;
                        ensure!(
                            sources.insert(coin.point, coin).is_none(),
                            "repeated source"
                        );
                    }
                }
            }
            Ok(block)
        })?;
        ensure!(required.is_empty(), "missing funding transaction");
        let mut found = BTreeMap::new();
        let mut locks = LockSet::default();
        for (id, outputs) in pending {
            let tx = record.transaction(id)?;
            let inclusion = record.inclusion(id)?;
            let source = sources
                .get(&tx.input[0].previous_output)
                .context("missing funding coin")?;
            check(source, tx, &mut locks)?;
            let tx = Arc::new(tx.clone());
            for (key, output) in outputs {
                found.insert(
                    key,
                    Self {
                        output: output.clone(),
                        confirmations: inclusion.confirmations,
                        fetched_blocks,
                        source: source.clone(),
                        tx: tx.clone(),
                    },
                );
            }
        }
        Ok(found)
    }
}

fn fields(tx: &Transaction) -> Result<(&[TxOut], &[u8])> {
    let (_, spendable) = tx.output.split_last().context("missing statements")?;
    ensure!(
        (2..=MAX_BATCH_SPENDS + 1).contains(&spendable.len()),
        "wrong output count"
    );
    let body = read_data(tx)?;
    ensure!(
        body.len() == SEALED * (spendable.len() - 1),
        "wrong statement size"
    );
    ensure!(
        body.chunks_exact(SEALED).is_sorted_by(|a, b| a < b),
        "unordered or duplicate statements"
    );
    Ok((spendable, body))
}

fn check_outputs(source: &Coin, spendable: &[TxOut]) -> Result<()> {
    let owner = destination(&source.output)?;
    ensure!(
        spendable
            .windows(2)
            .all(|pair| pair[0].script_pubkey < pair[1].script_pubkey),
        "reused or unordered payout"
    );
    for out in spendable {
        ensure!(destination(out)? != owner, "reused source");
        check_collection(out.value.to_sat())?;
    }
    Ok(())
}

/// Core verifies scripts. Replay additionally recognizes this particular
/// payment profile. The private itemization is checked separately.
fn check(source: &Coin, tx: &Transaction, locks: &mut LockSet) -> Result<u64> {
    let (spendable, body) = fields(tx)?;
    check_outputs(source, spendable)?;
    let owner = destination(&source.output)?;
    // Any one of the outputs must equal the residual after the others and
    // the exact fee. Its position does not designate the sender's change.
    let (last, rest) = spendable.split_last().context("missing payout")?;
    let expected = funded(
        source.sats(),
        rest.to_vec(),
        destination(last)?,
        Some(body.to_vec()),
    )?;
    let fee = verify_payment(source, tx, &expected)?;
    ensure!(locks.check(tx.input[0].witness.last().context("missing script")?)? == owner);
    Ok(fee)
}

#[cfg(test)]
#[path = "../tests/rounds/inbox.rs"]
mod tests;
