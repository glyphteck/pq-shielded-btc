//! Inputs to the funded regtest exercise. The public reader has no plan.
use super::{
    Account, Expected, Funding, HALVING_INTERVAL, History, Intent, Ledger, Locked, Node, PROOF_FEE,
    Programs, Round, SUBSIDY, Split, Store, fund, mine, owner_fee, payout_key, split,
};
use crate::{
    chain::{genesis, state_fee},
    participant::{AmountRange, collection},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, blockdata::constants::COINBASE_MATURITY};
use glyphteck_delivery::{
    local::encode,
    mix::{TRANSACTION_WIDTH, check_batch},
};
use glyphteck_regtest::{Coin, Engine};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Deposit {
    wallet: String,
    sats: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payment {
    from: String,
    recipients: Vec<Recipient>,
    withdrawal_sats: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recipient {
    to: String,
    range: AmountRange,
}

struct Balance {
    floor: u64,
    exact: bool,
    notes: usize,
}

/// One entry per requested operation. The planner and the runner must charge
/// exactly the same number of intermediate pool updates.
#[derive(Default)]
struct Schedule {
    before_payment: Vec<usize>,
    before_withdrawal: Vec<usize>,
    deposit_fees: Vec<u64>,
    split_opening_fee: Option<u64>,
    collections: usize,
}

/// Miner fees for the complete funded plan at the wallet's fixed rates.
/// Deposits and personal spends have separate funding. Only the pool
/// update fees come out of the payment balances.
#[derive(Serialize)]
pub struct PoolQuote {
    pub payments: usize,
    pub consolidations: usize,
    pub final_withdrawals: usize,
    pub fee_per_update_sats: u64,
    pub pool_fees_sats: u64,
    pub deposits: usize,
    pub deposit_fees_sats: u64,
    pub split_fees_sats: u64,
    pub personal_spends: usize,
    pub personal_fees_sats: u64,
    pub total_miner_fees_sats: u64,
    pub proofs: usize,
    pub signatures: usize,
}

impl Schedule {
    fn quote(&self) -> Result<PoolQuote> {
        let payments = self.before_payment.len();
        let final_withdrawals = self.before_withdrawal.len();
        let consolidations = self
            .before_payment
            .iter()
            .chain(&self.before_withdrawal)
            .sum::<usize>();
        let updates = payments + consolidations + final_withdrawals;
        let pool_fees_sats = updates as u64 * PROOF_FEE;
        let deposits = self.deposit_fees.len();
        let deposit_fees_sats = self.deposit_fees.iter().sum::<u64>();
        // A split has its own signed opening, issuance and two redemptions.
        let splits = usize::from(self.split_opening_fee.is_some());
        let split_proofs = 3 * splits;
        let split_fees_sats = self.split_opening_fee.unwrap_or(0) + split_proofs as u64 * PROOF_FEE;
        // Each collection uses the same one-input stateless spend. Amount
        // and destination do not change its size.
        let sweep = collection(OutPoint::null(), [0; 32], SUBSIDY)?;
        let personal_fees_sats = self.collections as u64 * owner_fee(&sweep);
        Ok(PoolQuote {
            payments,
            consolidations,
            final_withdrawals,
            fee_per_update_sats: PROOF_FEE,
            pool_fees_sats,
            deposits,
            deposit_fees_sats,
            split_fees_sats,
            personal_spends: self.collections,
            personal_fees_sats,
            total_miner_fees_sats: deposit_fees_sats
                + pool_fees_sats
                + split_fees_sats
                + personal_fees_sats,
            // The first deposit creates the pool. Each later deposit
            // spends a personal input and the previous pool state.
            proofs: deposits - 1 + updates + split_proofs,
            signatures: deposits + splits + self.collections,
        })
    }
}

/// Validate a local plan without obtaining program images, keys or a node.
pub fn quote(path: impl AsRef<Path>) -> Result<PoolQuote> {
    let plan: Plan = glyphteck_regtest::round::read(path.as_ref())?;
    plan.check()?.quote()
}

impl Balance {
    fn spendable(&self, schedule: &mut Vec<usize>) -> Result<u64> {
        ensure!(self.notes > 0, "sender has no notes");
        let merges = self.notes.saturating_sub(2);
        let fees = (u64::try_from(merges)? + 1)
            .checked_mul(PROOF_FEE)
            .context("fee overflow")?;
        let available = self
            .floor
            .checked_sub(fees)
            .context("insufficient balance after consolidation")?;
        ensure!(available > 0, "pool fees consume the balance");
        schedule.push(merges);
        Ok(available)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    deposits: Vec<Deposit>,
    payments: Vec<Payment>,
    withdrawals: Vec<String>,
    split: Option<Claims>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    first_claim_sats: u64,
}

// Values do not affect serialized output lengths. Quote the same transaction
// templates the wallet signs, before starting a potentially expensive proof.
fn funding_template() -> Coin {
    Coin {
        point: OutPoint::null(),
        output: TxOut {
            value: Amount::from_sat(SUBSIDY),
            script_pubkey: ScriptBuf::from_bytes(glyphteck_payments::p2mr([0; 32])),
        },
    }
}

pub(crate) fn check_deposit(sats: u64, opening: bool) -> Result<u64> {
    let coin = funding_template();
    let dust = coin.output.script_pubkey.minimal_non_dust().to_sat();
    ensure!(sats >= dust && sats < SUBSIDY, "invalid deposit");
    let fee = if opening {
        let deposit = super::Deposit {
            tag: [0; 32],
            value: sats,
            change_root: [0; 32],
            memo: vec![0; glyphteck_delivery::MEMO_BYTES],
        };
        owner_fee(&genesis::<super::Pool>([0; 32], &coin, &deposit)?.0)
    } else {
        state_fee(true)
    };
    ensure!(
        SUBSIDY - sats >= fee + dust,
        "deposit leaves insufficient change"
    );
    Ok(fee)
}

pub(crate) fn check_payout(sats: u64) -> Result<()> {
    collection(OutPoint::null(), [0; 32], sats)?;
    Ok(())
}

impl Plan {
    fn sources(&self) -> usize {
        self.deposits.len() + usize::from(self.split.is_some())
    }

    fn role(&self, name: &str) -> String {
        match self.deposits.iter().position(|d| d.wallet == name) {
            Some(i) => format!("source-{}", i + 1),
            None => format!("recipient-{name}"),
        }
    }

    /// Verify the least balance a wallet can have over the allowed amount
    /// ranges, before starting the prover or creating wallet state.
    fn check(&self) -> Result<Schedule> {
        ensure!(
            !self.deposits.is_empty() && self.sources() < HALVING_INTERVAL as usize,
            "expected full-subsidy funding"
        );
        ensure!(
            !self.payments.is_empty() && !self.withdrawals.is_empty(),
            "missing pool activity"
        );
        let mut balances = BTreeMap::new();
        let mut schedule = Schedule::default();
        for (i, deposit) in self.deposits.iter().enumerate() {
            schedule
                .deposit_fees
                .push(check_deposit(deposit.sats, i == 0)?);
            ensure!(
                balances
                    .insert(
                        &deposit.wallet,
                        Balance {
                            floor: deposit.sats,
                            exact: true,
                            notes: 1
                        }
                    )
                    .is_none(),
                "duplicate funding wallet"
            );
        }
        schedule.collections = self.withdrawals.len();
        for payment in &self.payments {
            let recipients = &payment.recipients;
            ensure!(
                (1..=2).contains(&recipients.len())
                    && recipients.iter().all(|r| r.to != payment.from)
                    && recipients.windows(2).all(|p| p[0].to != p[1].to),
                "expected one or two distinct recipients"
            );
            let sender = balances
                .get_mut(&payment.from)
                .context("sender has no notes")?;
            if let Some(sats) = payment.withdrawal_sats {
                check_payout(sats)?;
                schedule.collections += 1;
            }
            let budget = sender
                .spendable(&mut schedule.before_payment)?
                .checked_sub(payment.withdrawal_sats.unwrap_or(0))
                .context("insufficient balance")?;
            for recipient in recipients {
                recipient.range.check(budget)?;
            }
            let exact = recipients
                .iter()
                .all(|r| r.range.min_sats == r.range.max_sats);
            ensure!(
                recipients.len() == 1 || (sender.exact && exact),
                "two recipients require known funding and exact amounts"
            );
            let maximums = recipients
                .iter()
                .map(|r| ((), r.range.max_sats))
                .collect::<Vec<_>>();
            sender.floor =
                glyphteck_delivery::NoteBudget::for_payments(&maximums, 0)?.change(budget)?;
            sender.notes = usize::from(sender.floor > 0);
            sender.exact &= exact;
            for recipient in recipients {
                let payee = balances.entry(&recipient.to).or_insert(Balance {
                    floor: 0,
                    exact: true,
                    notes: 0,
                });
                payee.floor = payee
                    .floor
                    .checked_add(recipient.range.min_sats)
                    .context("balance overflow")?;
                payee.notes += 1;
                payee.exact &= recipient.range.min_sats == recipient.range.max_sats;
            }
        }
        for name in balances.keys() {
            ensure!(
                !name.is_empty()
                    && name.len() <= 64
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "invalid wallet name"
            );
        }
        for name in &self.withdrawals {
            let balance = balances
                .remove(name)
                .context("missing or repeated withdrawal")?;
            check_payout(balance.spendable(&mut schedule.before_withdrawal)?)?;
        }
        ensure!(
            balances.values().map(|b| b.floor).sum::<u64>()
                >= ScriptBuf::from_bytes(glyphteck_binding::lock([0; 32], [0; 32]))
                    .minimal_non_dust()
                    .to_sat(),
            "a continuing pool needs non-dust backing"
        );
        if let Some(split) = &self.split {
            let (opening, _) = genesis::<Split>([0; 32], &funding_template(), &[0; 32])?;
            split.claim_values(opening.output[0].value.to_sat() - PROOF_FEE)?;
            schedule.split_opening_fee = Some(owner_fee(&opening));
            schedule.collections += 2;
        }
        check_batch(schedule.collections, TRANSACTION_WIDTH)?;
        Ok(schedule)
    }

    fn pay(&self, apps: &Programs, store: &Store, schedule: &Schedule) -> Result<Vec<String>> {
        let (node, owners, coins) = fund(store, u32::try_from(self.sources())?)?;
        let mut accounts = BTreeMap::new();
        let mut sources = coins.into_iter().zip(owners);
        let mut deposits = self.deposits.iter().zip(sources.by_ref());
        let (deposit, (coin, owner)) = deposits.next().context("missing opening")?;
        let mut ledger = Ledger::start(
            &node,
            node.height()? + 1,
            apps.pool.id(),
            coin,
            deposit.sats,
        )?;
        ledger.check(&owner, Expected::Deposit(deposit.sats))?;
        accounts.insert(&deposit.wallet, owner);
        for (deposit, (coin, owner)) in deposits {
            ledger.add(&node, node.height()? + 1, coin, deposit.sats)?;
            ledger.check(&owner, Expected::Deposit(deposit.sats))?;
            accounts.insert(&deposit.wallet, owner);
        }
        for (step, payment) in self.payments.iter().enumerate() {
            let mut recipients = Vec::new();
            for recipient in &payment.recipients {
                if !accounts.contains_key(&recipient.to) {
                    accounts.insert(
                        &recipient.to,
                        Account::new(store, &self.role(&recipient.to))?,
                    );
                }
                recipients.push((accounts[&recipient.to].invoice()?, recipient.range));
            }
            let payer = &accounts[&payment.from];
            ledger.consolidate(&node, payer, schedule.before_payment[step])?;
            ledger.pay(
                &node,
                payer,
                Intent::Pay {
                    recipients,
                    withdrawal: payment.withdrawal_sats,
                },
            )?;
            ledger.check(payer, Expected::Notes(2 - payment.recipients.len()))?;
        }

        if let Some(claims) = &self.split {
            let (coin, issuer) = sources.next().context("missing split funding")?;
            claims.issue(&node, store, apps, coin, issuer)?;
        }
        let blocks = node.blocks(node.height()?)?;
        node.stop()?;
        Ok(blocks)
    }

    fn recover(&self, node: &Node, store: &Store, schedule: &Schedule) -> Result<Vec<Funding>> {
        let mut accounts = BTreeMap::new();
        let payers = self
            .payments
            .iter()
            .filter(|p| p.withdrawal_sats.is_some())
            .map(|p| &p.from);
        for name in payers
            .clone()
            .chain(&self.withdrawals)
            .collect::<BTreeSet<_>>()
        {
            accounts.insert(name, Account::resume(store, &self.role(name))?);
        }
        let mut history = History::default();
        // Remove the first incoming payment to a returning recipient. The
        // rebuilt wallet must no longer count that payment as spendable.
        if let Some(name) = self
            .withdrawals
            .iter()
            .find(|name| !self.deposits.iter().any(|d| d.wallet == **name))
        {
            let step = self
                .payments
                .iter()
                .position(|p| p.recipients.iter().any(|r| &r.to == name))
                .context("missing incoming payment")?;
            let first_payment =
                COINBASE_MATURITY + 1 + u32::try_from(self.sources() + self.deposits.len())?;
            let prior_merges: usize = schedule.before_payment[..=step].iter().sum();
            node.check_rollback(
                first_payment + u32::try_from(step + prior_merges)?,
                |short| {
                    history = History::default().extend(short)?;
                    history
                        .pool
                        .as_ref()
                        .context("missing pool")?
                        .check(&accounts[name], Expected::Notes(0))
                },
            )?;
        }
        let history = history.extend(node)?;
        let mut ledger = history.pool.context("no confirmed pool")?;
        let mut pending = history.pending;
        let mut collections = Vec::new();
        ensure!(
            payers.clone().count() == history.withdrawal_heights.len(),
            "withdrawal count changed"
        );
        for (name, height) in payers.zip(history.withdrawal_heights) {
            let payment = node.block(height)?;
            let key = payout_key(&accounts[name], &payment.txdata[1])?;
            let coin = pending.pop_front().context("missing prior withdrawal")?;
            collections.push(Funding { key, coin });
        }
        ensure!(pending.is_empty(), "unexpected payout");
        for (step, name) in self.withdrawals.iter().enumerate() {
            let owner = &accounts[name];
            ledger.consolidate(node, owner, schedule.before_withdrawal[step])?;
            let tx = ledger.pay(node, owner, Intent::Close)?;
            let key = payout_key(owner, &tx)?;
            ledger.check(owner, Expected::Notes(0))?;
            collections.push(Funding {
                key,
                coin: Coin::at(&tx, 1)?,
            });
        }

        if let Some(claims) = &self.split {
            claims.redeem(
                node,
                store,
                history.issued.context("missing claims")?,
                history.split.context("missing split")?,
                &mut collections,
            )?;
        } else {
            ensure!(
                history.issued.is_none() && history.split.is_none(),
                "unplanned split"
            );
        }
        Ok(collections)
    }
}

impl Claims {
    fn claim_values(&self, total: u64) -> Result<[u64; 2]> {
        let first = self.first_claim_sats;
        let second = total.checked_sub(first).context("underfunded claims")?;
        ensure!(
            first > PROOF_FEE && second > PROOF_FEE,
            "claim cannot pay its fee"
        );
        check_payout(first - PROOF_FEE)?;
        check_payout(second - PROOF_FEE)?;
        Ok([first, second])
    }

    fn issue(
        &self,
        node: &Node,
        store: &Store,
        apps: &Programs,
        split: Funding,
        issuer: Account,
    ) -> Result<()> {
        let claims = [
            Account::new(store, "claim-one")?,
            Account::new(store, "claim-two")?,
        ];
        let owner = issuer.invoice()?.owner;
        let opening = split.split()?;
        let ready = Locked::<Split>::read_opening(&opening, apps.split.id(), &split.coin, &owner)?;
        mine(node, &opening, node.height()? + 1, owner_fee(&opening))?;
        let amounts = self.claim_values(
            ready
                .coin
                .sats()
                .checked_sub(PROOF_FEE)
                .context("issuance fee")?,
        )?;
        let issue = issuer.issue(
            &ready,
            [
                (claims[0].invoice()?, amounts[0]),
                (claims[1].invoice()?, amounts[1]),
            ],
        )?;
        mine(node, &issue, node.height()? + 1, PROOF_FEE)
    }

    fn redeem(
        &self,
        node: &Node,
        store: &Store,
        deliveries: [super::Delivery; 2],
        issued: Locked<Split>,
        collections: &mut Vec<Funding>,
    ) -> Result<()> {
        let amounts = self.claim_values(issued.coin.sats())?;
        let mut current = Some(issued);
        // The two claims can be redeemed independently and in either order.
        for (i, role) in ["claim-one", "claim-two"].into_iter().enumerate().rev() {
            let owner = Account::resume(store, role)?;
            let active = current.take().context("missing claim")?;
            ensure!(node.unspent(&active.coin)?);
            let tx = owner.claim(&active, &deliveries)?;
            mine(node, &tx, node.height()? + 1, PROOF_FEE)?;
            let (next, event) = active.read(&tx, None)?;
            let split::Event::Redeem { commitment, payout } = event else {
                anyhow::bail!("expected claim")
            };
            ensure!(
                commitment == deliveries[i].commitment && payout.sats == amounts[i] - PROOF_FEE
            );
            let key = owner.payout(commitment)?;
            ensure!(key.root() == payout.root);
            collections.push(Funding {
                key,
                coin: Coin::at(&tx, usize::from(next.is_some()))?,
            });
            current = next;
        }
        ensure!(current.is_none(), "uncollected claim");
        Ok(())
    }
}

/// Run a local payment plan and save only public bitcoin blocks.
pub fn create(store: &Store, path: impl AsRef<Path>) -> Result<Round> {
    let plan: Plan = glyphteck_regtest::round::read(path.as_ref())?;
    let schedule = plan.check()?;
    store.remember("plan", &encode(&plan)?, || Ok(()))?;
    let apps = Programs::pinned()?;
    let blocks = plan.pay(&apps, store, &schedule)?;
    let node = Node::import(Engine::Proof, &blocks)?;
    let collections = plan.recover(&node, store, &schedule)?;
    for tx in Funding::collect(collections)? {
        mine(&node, &tx, node.height()? + 1, owner_fee(&tx))?;
    }
    let blocks = node.blocks(node.height()?)?;
    node.stop()?;
    Ok(Round { blocks })
}

#[cfg(test)]
#[path = "../../tests/rounds/plans.rs"]
mod tests;
