//! Rebuild a pool and a split by following their state coins. A private
//! payment's route cannot be inferred from its position in the chain.
use super::{
    Costs, Delivery, HALVING_INTERVAL, Hash, Images, Ledger, Locked, Node, Publication, RATE,
    Receipt, SUBSIDY, Split, metadata, owner_fee, pool, split, state_fee,
};
use crate::p2mr;
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{OutPoint, ScriptBuf, Transaction, blockdata::constants::COINBASE_MATURITY};
use glyphteck_regtest::Coin;
use std::collections::{BTreeMap, HashSet, VecDeque};

#[derive(Default)]
pub(super) struct History {
    through: Option<(u32, bitcoin::BlockHash)>,
    pub pool: Option<Ledger>,
    pub split: Option<Locked<Split>>,
    pub issued: Option<[Delivery; 2]>,
    pub pending: VecDeque<Coin>,
    pub withdrawal_heights: Vec<u32>,
    funding: VecDeque<Coin>,
    sources: u32,
    live: BTreeMap<OutPoint, Coin>,
    personal: HashSet<ScriptBuf>,
    publications: Vec<Publication>,
    principal: u64,
    change: u64,
    paid: u64,
    collected: u64,
    spends: usize,
    all: Costs,
    deposits: Costs,
    transfers: Costs,
    withdrawals: Costs,
    claims: Costs,
    collections: Costs,
}

impl History {
    /// Partial histories are also used to restore wallets after a restart or
    /// reorganization. Only finish() can produce a complete public receipt.
    pub fn extend(self, node: &Node) -> Result<Self> {
        self.scan(node, None, |_, _| Ok(()))
    }

    /// Check the exact public bytes in the same pass that follows the coins.
    pub fn recording(node: &Node, blocks: &[String]) -> Result<Self> {
        Self::observe(node, blocks, None)
    }

    pub(super) fn observe(
        node: &Node,
        blocks: &[String],
        observer: Option<&mut super::Scan>,
    ) -> Result<Self> {
        let history = Self::default().scan(node, observer, |height, block| {
            ensure!(
                blocks.get(height as usize - 1)
                    == Some(&bitcoin::consensus::encode::serialize_hex(block)),
                "unexpected branch at {height}"
            );
            Ok(())
        })?;
        ensure!(
            history.point()?.0 as usize == blocks.len(),
            "unexpected block count"
        );
        Ok(history)
    }

    pub fn point(&self) -> Result<(u32, bitcoin::BlockHash)> {
        self.through.context("missing checked tip")
    }

    // Consume the checkpoint. A failed scan cannot leave partially applied
    // transfers on a ledger that a caller can use for a balance.
    fn scan(
        mut self,
        node: &Node,
        mut observer: Option<&mut super::Scan>,
        mut check: impl FnMut(u32, &bitcoin::Block) -> Result<()>,
    ) -> Result<Self> {
        let selected = node.tip()?;
        let (from, mut previous) = self.through.unwrap_or_else(|| {
            (
                0,
                bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                    .block_hash(),
            )
        });
        ensure!(from <= selected.0, "checkpoint above current tip");
        let images = Images::pinned()?;
        for index in from..selected.0 {
            let h = index + 1;
            let block = node.block(h)?;
            ensure!(
                block.header.prev_blockhash == previous
                    && block.check_merkle_root()
                    && block.check_witness_commitment(),
                "inconsistent regtest block at {h}"
            );
            check(h, &block)?;
            previous = block.block_hash();
            let cb = block.txdata.first().context("empty block")?;
            ensure!(cb.is_coinbase());
            let funded = cb
                .output
                .first()
                .is_some_and(|o| !o.script_pubkey.is_op_return());
            ensure!(
                cb.output
                    .iter()
                    .skip(usize::from(funded))
                    .all(|o| o.script_pubkey.is_op_return()),
                "unexpected mining reward"
            );
            if funded {
                ensure!(
                    h == self.sources + 1 && h < HALVING_INTERVAL,
                    "unexpected funding height"
                );
                let coin = Coin::at(cb, 0)?;
                ensure!(coin.sats() == SUBSIDY, "unexpected subsidy");
                self.sources += 1;
                self.insert(coin.clone())?;
                self.funding.push_back(coin);
            }
            let active = h > self.sources + COINBASE_MATURITY;
            ensure!(
                block.txdata.len() == 1 + usize::from(active),
                "unexpected transactions at {h}"
            );
            if active {
                self.apply(h, &block.txdata[1], &images, observer.as_deref_mut())
                    .with_context(|| format!("payment at {h}"))?;
            }
        }
        ensure!(previous == selected.1, "wrong checkpoint or tip changed");
        for coin in self.live.values() {
            ensure!(
                node.unspent_at(coin, selected.1)?,
                "missing confirmed output"
            );
        }
        ensure!(node.tip()? == selected, "tip changed during recovery");
        self.through = Some(selected);
        Ok(self)
    }

    fn insert(&mut self, coin: Coin) -> Result<()> {
        let script = &coin.output.script_pubkey;
        if !glyphteck_binding::is_proof(script.as_bytes()) {
            ensure!(
                bdk_wallet::p2mr::is_p2mr(script) && self.personal.insert(script.clone()),
                "invalid or repeated personal destination"
            );
        }
        ensure!(
            self.live.insert(coin.point, coin).is_none(),
            "duplicate output"
        );
        Ok(())
    }

    fn deposit(&mut self, tx: &Transaction, fee: u64, sats: u64) -> Result<()> {
        let returned = Coin::at(tx, 1)?;
        ensure!(
            returned
                .sats()
                .checked_add(sats)
                .and_then(|v| v.checked_add(fee))
                == Some(SUBSIDY),
            "incorrect deposit change"
        );
        self.principal += sats;
        self.change += returned.sats();
        Ok(())
    }

    fn apply(
        &mut self,
        height: u32,
        tx: &Transaction,
        images: &Images,
        observer: Option<&mut super::Scan>,
    ) -> Result<()> {
        let previous = tx
            .input
            .iter()
            .map(|i| {
                self.live
                    .remove(&i.previous_output)
                    .context("untracked input")
            })
            .collect::<Result<Vec<_>>>()?;
        let last = previous.last().context("missing input")?;
        let total = previous.iter().try_fold(0u64, |sum, c| {
            sum.checked_add(c.sats()).context("input overflow")
        })?;
        let fee = tx.output.iter().try_fold(total, |left, out| {
            left.checked_sub(out.value.to_sat())
                .context("outputs exceed funding")
        })?;
        let funding = if previous.first() == self.funding.front() {
            self.funding.pop_front()
        } else {
            None
        };
        let mut opening = false;
        let (cost, group) = if let Some(pool) = self.pool.as_mut().filter(|p| p.tip.coin == *last) {
            let event = pool.follow(tx, funding.as_ref(), observer)?;
            match event {
                pool::Event::Deposit(d) => {
                    ensure!(funding.is_some(), "missing deposit coin");
                    self.deposit(tx, fee, d.value)?;
                    (state_fee(true), &mut self.deposits)
                }
                pool::Event::Spend { payout, .. } => {
                    ensure!(funding.is_none(), "unexpected deposit");
                    if let Some(p) = payout {
                        let coin = Coin::at(tx, 1)?;
                        ensure!(coin.sats() == p.sats && p.sats > 0, "incorrect withdrawal");
                        self.paid += p.sats;
                        self.withdrawal_heights.push(height);
                        self.pending.push_back(coin);
                        (state_fee(false), &mut self.withdrawals)
                    } else {
                        (state_fee(false), &mut self.transfers)
                    }
                }
            }
        } else if let Some(split) = self.split.as_ref().filter(|s| s.coin == *last) {
            let (next, event) = split.read(tx, None)?;
            match event {
                split::Event::Issue(pair) => {
                    ensure!(self.issued.replace(pair).is_none(), "repeated issuance");
                }
                split::Event::Redeem { payout, .. } => {
                    let coin = Coin::at(tx, usize::from(next.is_some()))?;
                    ensure!(coin.sats() == payout.sats, "incorrect redemption");
                    self.pending.push_back(coin);
                }
            }
            self.split = next;
            (state_fee(false), &mut self.claims)
        } else if let Some(source) = funding {
            ensure!(previous.len() == 1);
            opening = true;
            if self.pool.is_none() {
                let ledger = Ledger::opening(images.pool, &source, tx)?;
                if let Some(scan) = observer {
                    scan.witness = Some(crate::WalletWitness::restore(
                        &scan.wallet,
                        &ledger.tip.state,
                        &ledger.deliveries,
                    )?);
                }
                self.deposit(tx, fee, ledger.tip.coin.sats())?;
                self.pool = Some(ledger);
                (owner_fee(tx), &mut self.deposits)
            } else {
                ensure!(
                    self.split.is_none() && self.issued.is_none() && self.funding.is_empty(),
                    "unexpected program opening"
                );
                let owner = metadata::<Hash>(tx)?;
                self.split = Some(Locked::<Split>::read_opening(
                    tx,
                    images.split,
                    &source,
                    &owner,
                )?);
                (owner_fee(tx), &mut self.claims)
            }
        } else {
            let payout = self
                .pending
                .pop_front()
                .context("unrecognized collection")?;
            ensure!(
                previous.len() == 1 && *last == payout && tx.output.len() == 1,
                "incorrect collection"
            );
            p2mr::verify_owner(tx, &[payout.output])?;
            ensure!(bdk_wallet::p2mr::is_p2mr(&tx.output[0].script_pubkey));
            self.collected += tx.output[0].value.to_sat();
            (owner_fee(tx), &mut self.collections)
        };
        ensure!(
            cost == fee && fee >= RATE * tx.vsize() as u64,
            "fee mismatch"
        );
        group.record(tx, fee, &previous);
        self.all.record(tx, fee, &previous);
        self.spends += 1;
        for (i, out) in tx.output.iter().enumerate() {
            if out.script_pubkey.is_op_return() {
                ensure!(opening && i + 1 == tx.output.len(), "unexpected data");
                self.publications
                    .push(Publication::from_last_output(height, tx)?);
            } else {
                self.insert(Coin::at(tx, i)?)?;
            }
        }
        Ok(())
    }

    pub fn finish(self) -> Result<(Receipt, Ledger)> {
        let (height, tip) = self.point()?;
        let pool = self.pool.context("missing pool")?;
        if !self.funding.is_empty() || !self.pending.is_empty() || self.split.is_some() {
            bail!("incomplete funding, redemption or collection");
        }
        ensure!(self.withdrawals.proofs > 0, "missing pool withdrawal");
        let splits = usize::from(self.issued.is_some());
        let backing = pool.tip.coin.sats();
        let funded = u64::from(self.sources) * SUBSIDY;
        let deposits = self.deposits.signatures;
        ensure!(deposits + splits == self.sources as usize && self.deposits.proofs + 1 == deposits);
        ensure!(
            self.live.len() == deposits + self.collections.signatures + 1
                && self.live.get(&pool.tip.coin.point) == Some(&pool.tip.coin)
        );
        ensure!(self.change + self.deposits.fees + self.principal == deposits as u64 * SUBSIDY);
        ensure!(
            backing + self.paid + self.transfers.fees + self.withdrawals.fees == self.principal,
            "pool does not reconcile"
        );
        ensure!(
            backing + self.collected + self.change + self.all.fees == funded,
            "unreconciled bitcoin"
        );
        ensure!(
            self.publications.len() == 1 + splits
                && self.claims.signatures == splits
                && self.claims.proofs == 3 * splits,
            "incorrect opening, issuance or claim count"
        );
        ensure!(
            self.collections.signatures == self.withdrawals.proofs + 2 * splits,
            "missing payout"
        );
        let images = Images::pinned()?;
        let receipt = Receipt {
            tip,
            blocks: height as usize,
            spends: self.spends,
            publications: self.publications,
            pool_image: images.pool,
            split_image: images.split,
            backing_sats: backing,
            change_sats: self.change,
            collected_sats: self.collected,
            live_outputs: self.live.len(),
            all: self.all,
            deposits: self.deposits,
            transfers: self.transfers,
            withdrawals: self.withdrawals,
            collections: self.collections,
            split: self.claims,
        };
        Ok((receipt, pool))
    }
}
