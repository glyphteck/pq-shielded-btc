//! Replay public channel exits and timeouts without the private payments.
use super::*;
use crate::pqsb::{destination, verify_payment};
use glyphteck_delivery::recovery::Backup;
use glyphteck_regtest::Engine;
use std::time::Instant;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Branches {
    pub(super) funding: Vec<String>,
    // Both extensions start at the first block after funding.
    pub(super) collected: Vec<String>,
    pub(super) expired: Vec<String>,
}

/// The close and refund are alternatives. In a multi-channel recording
/// the first recipient collects and the last channel also has a refund.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct ChannelCosts {
    pub channels: usize,
    pub locked_sats: u64,
    pub payee_sats: u64,
    pub funding_sats: u64,
    pub claim_sats: u64,
    pub sweep_sats: u64,
    pub refund_sats: u64,
    pub refund_delay: u16,
}

#[derive(serde::Serialize)]
struct Report {
    #[serde(flatten)]
    costs: ChannelCosts,
    funding_vbytes: usize,
    claim_vbytes: usize,
    sweep_vbytes: usize,
    refund_vbytes: usize,
}

pub(super) fn rejected_early(node: &RegtestNode, refund: &Transaction) -> Result<()> {
    let reason = node
        .policy_rejection(refund)?
        .context("early refund accepted")?;
    ensure!(
        reason.contains("non-BIP68-final"),
        "unexpected rejection {reason}"
    );
    Ok(())
}

pub(super) fn only_payment(block: &bitcoin::Block) -> Result<&Transaction> {
    ensure!(block.txdata.len() == 2);
    Ok(&block.txdata[1])
}

pub(super) fn read_contract(close: &Transaction, refund_blocks: u16) -> Result<Contract> {
    ensure!(close.input.len() == 1 && close.output.len() == 3 && close.input[0].witness.len() == 4);
    let script = bitcoin::Script::from_bytes(&close.input[0].witness[3]);
    let key = |index: usize| -> Result<PublicKey> {
        let Some(bitcoin::script::Instruction::PushBytes(bytes)) =
            script.instructions_minimal().nth(index).transpose()?
        else {
            anyhow::bail!("missing channel key")
        };
        Ok(PublicKey::from_slice(bytes.as_bytes())?)
    };
    let terms = Contract {
        payer: key(1)?,
        payee: key(3)?,
        change: destination(&close.output[1])?,
        payout: destination(&close.output[0])?,
        refund_blocks,
        release: Release::Mutual,
    };
    ensure!(script == terms.script()?.as_script());
    ensure!(glyphteck_regtest::read_data(close)?.len() == 32);
    Ok(terms)
}

impl Branches {
    pub(super) fn replay(&self) -> Result<()> {
        self.costs().map(drop)
    }

    /// All claims settle independently. On the second history the last
    /// payee never closes. Earlier claims must still be spendable. Public
    /// blocks cannot establish the number or content of private updates.
    pub(super) fn costs(&self) -> Result<ChannelCosts> {
        let prefix = u32::try_from(self.funding.len())?;
        ensure!(prefix > 1, "missing funding prefix");
        let node = RegtestNode::import(Engine::Stock, &self.funding)?;
        let opening = Coin::at(&node.block(1)?.txdata[0], 0)?;
        let funded = node.block(prefix)?;
        let parent = only_payment(&funded)?;
        let (change, locks) = parent.output.split_last().context("missing change")?;
        let n = locks.len();
        let delay = u16::try_from(self.expired.len())?;
        ensure!(n > 0 && n < self.expired.len() && self.collected.len() == n + 1);
        ensure!(self.expired[..n - 1] == self.collected[..n - 1]);
        let branch = crate::chain::Chain::decode(&self.collected)?;
        let claims = branch[..n]
            .iter()
            .map(only_payment)
            .collect::<Result<Vec<_>>>()?;
        let sweep = only_payment(&branch[n])?;
        let refund_chain = crate::chain::Chain::decode(&self.expired)?;
        let refund = only_payment(refund_chain.last().context("missing refund")?)?;
        ensure!(
            refund.input.len() == 1
                && refund.input[0].witness.len() == 3
                && refund.output.len() == 1
        );
        ensure!(
            refund_chain[n - 1..self.expired.len() - 1]
                .iter()
                .all(|b| b.txdata.len() == 1)
        );
        let lock = Coin::at(parent, n - 1)?;
        let last_terms = read_contract(claims[n - 1], delay)?;
        // Keep a recipient's signed path alongside the payer's refund.
        // Neither observer can choose a confirmation height.
        let terminal = claims[n - 1];
        let route = exit::Route::single(
            &last_terms,
            &lock,
            Policy {
                confirmations: 1,
                claim_blocks: 3,
            },
            terminal.clone(),
        )?;
        let before = node.history_scans();
        let posts_before = node.rpc_posts();
        let start = Instant::now();
        let (holder, path) = route.ticket(&node)?;
        let issue = start.elapsed();
        let between = node.history_scans();
        let posts_between = node.rpc_posts();
        let start = Instant::now();
        let ready = holder.inspect(&node, &path)?;
        let inspect = start.elapsed();
        let issue_posts = posts_between - posts_before;
        let inspect_posts = node.rpc_posts() - posts_between;
        let issue_scans = between - before;
        let inspect_scans = node.history_scans() - between;
        ensure!(
            issue_scans == 0 && inspect_scans == 0,
            "scanned before close"
        );
        ensure!(
            ready.blocks_before_refund == Some(u32::from(delay) - 1)
                && ready.confirmed.is_none()
                && ready.in_mempool == 0
                && matches!(ready.pending.as_slice(), [(tx, fee)]
                    if tx == terminal && *fee == route.steps[0].fee)
        );
        eprintln!(
            "funded ticket {issue:?} ({issue_posts} posts, {issue_scans} scans)   \
             inspect {inspect:?} ({inspect_posts} posts, {inspect_scans} scans)"
        );
        let wallet = Backup::new(b"public refund replay")?;
        let (ticket, bytes) = last_terms.retain_refund(&wallet, &lock, refund)?;
        ensure!(RefundTicket::restore(&wallet, &lock)? == (ticket, bytes.clone()));
        drop(wallet);
        let mut corrupt = bytes.clone();
        corrupt[0] ^= 1;
        ensure!(ticket.relay(&node, &corrupt).is_err());
        let mut contracts = vec![];
        let mut paid = 0;
        let mut locked = 0;
        let mut size = 0;
        let mut cost = 0;
        for (i, close) in claims.iter().enumerate() {
            let terms = read_contract(close, delay)?;
            let coin = Coin::at(parent, i)?;
            let charge = terms.fee(false)?;
            let principal = coin.sats().checked_sub(charge).context("unfunded lock")?;
            ensure!(coin.output == terms.funding(principal)? && node.unspent(&coin)?);
            ensure!(close.input[0].previous_output == coin.point);
            node.check_spend(close, charge)?;
            if i + 1 == n {
                node.admit(close, charge)?;
                ensure!(
                    ticket.relay(&node, &bytes)? == RefundStatus::Competing(close.compute_txid())
                );
            }
            node.submit_block(&self.collected[i])?;
            ensure!(!node.unspent(&coin)? && node.unspent(&Coin::at(close, 0)?)?);
            size += close.vsize();
            cost += charge;
            paid += close.output[0].value.to_sat();
            locked += coin.sats();
            contracts.push((terms, principal));
        }
        let expected = funding(&opening, &contracts, destination(change)?)?;
        let miner = verify_payment(&opening, parent, &expected)?;
        // A confirmed close already paid the recipient. The optional
        // personal spend is a distinct transaction on this branch.
        let paid_out = holder.inspect(&node, &path)?;
        ensure!(
            paid_out.payout == Coin::at(terminal, 0)?
                && paid_out.confirmed == Some(OutputState::Available { confirmations: 1 })
                && paid_out.unconfirmed() == 0,
            "expected the confirmed payout before collection"
        );
        let sweep_fee = verify_payment(&Coin::at(claims[0], 0)?, sweep, &sweep.output)?;
        node.check_spend(sweep, sweep_fee)?;
        node.submit_block(&self.collected[n])?;
        ensure!(node.unspent(&Coin::at(sweep, 0)?)?);
        ensure!(node.policy_rejection(refund)?.is_some());
        ensure!(
            ticket.relay(&node, &bytes)? == RefundStatus::OtherConfirmed(terminal.compute_txid())
        );
        let closed = holder.relay(&node, &path)?;
        ensure!(closed.unconfirmed() == 0);
        // The recording collects the first payout. Only the single channel
        // case collects the last one watched by this ticket.
        let by = sweep.compute_txid();
        let first = Coin::at(claims[0], 0)?;
        let spent = Some(OutputState::Spent(by));
        ensure!(OutputState::read(&node, &first)? == spent);
        let last = if n == 1 {
            spent
        } else {
            Some(OutputState::Available { confirmations: 2 })
        };
        ensure!(closed.confirmed == last);
        node.check_rollback(node.height()?, |short| {
            let pending = Some(OutputState::PendingSpend {
                confirmations: u32::try_from(n)?,
                by,
            });
            ensure!(OutputState::read(short, &first)? == pending);
            let restored = holder.inspect(short, &path)?;
            let last = if n == 1 {
                pending
            } else {
                Some(OutputState::Available { confirmations: 1 })
            };
            ensure!(restored.unconfirmed() == 0 && restored.confirmed == last);
            Ok(())
        })?;
        let before = node.history_scans();
        ensure!(holder.inspect(&node, &path)?.confirmed == closed.confirmed);
        let scans = node.history_scans() - before;
        ensure!(scans == usize::from(n == 1), "unexpected payout scan count");
        eprintln!("after collection rollback and restoration   {scans} payout scans");
        node.stop()?;

        let terms = contracts[n - 1].0;
        ensure!(refund.input[0].previous_output == lock.point);
        ensure!(refund.input[0].witness[2] == *terms.script()?.as_bytes());
        ensure!(refund.input[0].sequence == Sequence::from_height(delay));
        let refund_fee = terms.fee(true)?;
        ensure!(
            refund.output[0]
                == pay(
                    terms.change,
                    lock.sats().checked_sub(refund_fee).context("refund fee")?
                )
        );
        let timeout = RegtestNode::import(Engine::Stock, &self.funding)?;
        let (last, waiting) = self.expired.split_last().context("no timeout")?;
        for (i, raw) in waiting.iter().enumerate() {
            ensure!(
                ticket.relay(&timeout, &bytes)?
                    == RefundStatus::Waiting((waiting.len() - i) as u32)
            );
            rejected_early(&timeout, refund)?;
            timeout.submit_block(raw)?;
        }
        timeout.check_spend(refund, refund_fee)?;
        ensure!(ticket.inspect(&timeout, &bytes)? == RefundStatus::Ready);
        for _ in 0..2 {
            ensure!(ticket.relay(&timeout, &bytes)? == RefundStatus::InMempool);
        }
        timeout.submit_block(last)?;
        ensure!(
            ticket.relay(&timeout, &bytes)?
                == RefundStatus::Returned(OutputState::Available { confirmations: 1 })
        );
        timeout.check_rollback(timeout.height()?, |short| {
            ensure!(ticket.relay(short, &bytes)? == RefundStatus::InMempool);
            Ok(())
        })?;
        ensure!(
            ticket.inspect(&timeout, &bytes)?
                == RefundStatus::Returned(OutputState::Available { confirmations: 1 })
        );
        ensure!(timeout.policy_rejection(claims[n - 1])?.is_some());
        ensure!(timeout.unspent(&Coin::at(refund, 0)?)?);
        for claim in &claims[..n - 1] {
            ensure!(timeout.unspent(&Coin::at(claim, 0)?)?);
        }
        timeout.stop()?;

        // The same funding transaction confirms two heights later. Its
        // original refund remains valid, but the original deadline does not.
        let shifted = RegtestNode::import(Engine::Stock, &self.funding[..prefix as usize - 1])?;
        ensure!(ticket.inspect(&shifted, &bytes)? == RefundStatus::Unavailable);
        ensure!(holder.inspect(&shifted, &path).is_err());
        shifted.mine_empty(2)?;
        shifted.broadcast_and_mine(parent, prefix + 2, miner)?;
        shifted.mine_empty(u32::from(delay) - 2)?;
        let closing = holder.inspect(&shifted, &path)?;
        ensure!(
            closing.blocks_before_refund == Some(1)
                && closing
                    .pending
                    .first()
                    .is_some_and(|(tx, _)| tx == terminal)
        );
        ensure!(ticket.relay(&shifted, &bytes)? == RefundStatus::Waiting(1));
        rejected_early(&shifted, refund)?;
        shifted.mine_empty(1)?;
        ensure!(holder.relay(&shifted, &path).is_err());
        ensure!(ticket.relay(&shifted, &bytes)? == RefundStatus::InMempool);
        shifted.mine_empty(1)?;
        ensure!(
            ticket.inspect(&shifted, &bytes)?
                == RefundStatus::Returned(OutputState::Available { confirmations: 1 })
        );
        ensure!(holder.inspect(&shifted, &path).is_err());
        shifted.stop()?;
        let report = Report {
            costs: ChannelCosts {
                channels: n,
                locked_sats: locked,
                payee_sats: paid,
                funding_sats: miner,
                claim_sats: cost,
                sweep_sats: sweep_fee,
                refund_sats: refund_fee,
                refund_delay: delay,
            },
            funding_vbytes: parent.vsize(),
            claim_vbytes: size,
            sweep_vbytes: sweep.vsize(),
            refund_vbytes: refund.vsize(),
        };
        println!("{}", serde_json::to_string(&report)?);
        Ok(report.costs)
    }
}
