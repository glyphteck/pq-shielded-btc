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
    to: String,
    range: AmountRange,
    withdrawal_sats: Option<u64>,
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

pub(crate) fn check_deposit(sats: u64, opening: bool) -> Result<()> {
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
    Ok(())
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
    fn check(&self) -> Result<()> {
        ensure!(
            !self.deposits.is_empty() && self.sources() < HALVING_INTERVAL as usize,
            "expected full-subsidy funding"
        );
        ensure!(
            !self.payments.is_empty() && !self.withdrawals.is_empty(),
            "missing pool activity"
        );
        let mut balances = BTreeMap::new();
        for (i, deposit) in self.deposits.iter().enumerate() {
            check_deposit(deposit.sats, i == 0)?;
            ensure!(
                balances
                    .insert(&deposit.wallet, (deposit.sats, 1usize))
                    .is_none(),
                "duplicate funding wallet"
            );
        }
        let mut collections = self.withdrawals.len();
        for payment in &self.payments {
            ensure!(payment.from != payment.to, "self payment");
            let (balance, count) = balances
                .get_mut(&payment.from)
                .context("sender has no notes")?;
            ensure!(
                (1..=2).contains(count),
                "a payment consumes one or two notes"
            );
            if let Some(sats) = payment.withdrawal_sats {
                check_payout(sats)?;
                collections += 1;
            }
            let budget = balance
                .checked_sub(PROOF_FEE)
                .and_then(|v| v.checked_sub(payment.withdrawal_sats.unwrap_or(0)))
                .context("insufficient balance")?;
            payment.range.check(budget)?;
            *balance = budget - payment.range.max_sats;
            *count = 1;
            let payee = balances.entry(&payment.to).or_default();
            payee.0 = payee
                .0
                .checked_add(payment.range.min_sats)
                .context("balance overflow")?;
            payee.1 += 1;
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
            let (balance, count) = balances
                .remove(name)
                .context("missing or repeated withdrawal")?;
            ensure!(
                (1..=2).contains(&count) && balance > PROOF_FEE,
                "withdrawal needs one or two funded notes"
            );
            check_payout(balance - PROOF_FEE)?;
        }
        ensure!(
            balances.values().map(|(sats, _)| sats).sum::<u64>()
                >= ScriptBuf::from_bytes(glyphteck_binding::lock([0; 32], [0; 32]))
                    .minimal_non_dust()
                    .to_sat(),
            "a continuing pool needs non-dust backing"
        );
        if let Some(split) = &self.split {
            let (opening, _) = genesis::<Split>([0; 32], &funding_template(), &[0; 32])?;
            split.claim_values(opening.output[0].value.to_sat() - PROOF_FEE)?;
            collections += 2;
        }
        check_batch(collections, TRANSACTION_WIDTH)?;
        Ok(())
    }

    fn pay(&self, apps: &Programs, store: &Store) -> Result<Vec<String>> {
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
        for payment in &self.payments {
            if !accounts.contains_key(&payment.to) {
                accounts.insert(&payment.to, Account::new(store, &self.role(&payment.to))?);
            }
            let payer = &accounts[&payment.from];
            let to = accounts[&payment.to].invoice()?;
            ledger.pay(
                &node,
                payer,
                Intent::Pay {
                    to,
                    range: payment.range,
                    withdrawal: payment.withdrawal_sats,
                },
            )?;
            ledger.check(payer, Expected::Notes(1))?;
        }

        if let Some(claims) = &self.split {
            let (coin, issuer) = sources.next().context("missing split funding")?;
            claims.issue(&node, store, apps, coin, issuer)?;
        }
        let blocks = node.blocks(node.height()?)?;
        node.stop()?;
        Ok(blocks)
    }

    fn recover(&self, node: &Node, store: &Store) -> Result<Vec<Funding>> {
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
                .position(|p| &p.to == name)
                .context("missing incoming payment")?;
            let first_payment =
                COINBASE_MATURITY + 1 + u32::try_from(self.sources() + self.deposits.len())?;
            node.check_rollback(first_payment + u32::try_from(step)?, |short| {
                let past = History::read(short)?;
                past.pool
                    .context("missing pool")?
                    .check(&accounts[name], Expected::Notes(0))
            })?;
        }
        let history = History::read(node)?;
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
        for name in &self.withdrawals {
            let owner = &accounts[name];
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
    plan.check()?;
    store.remember("plan", &encode(&plan)?, || Ok(()))?;
    let apps = Programs::pinned()?;
    let blocks = plan.pay(&apps, store)?;
    let node = Node::import(Engine::Proof, &blocks)?;
    let collections = plan.recover(&node, store)?;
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
