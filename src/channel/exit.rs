//! Watch-only handoff of a finished claim or a signed path through a payout tree.
//! The digest is an independent approval. Whoever receives the transaction
//! bytes can force publication, including before the owner asks them to.
use super::*;
use crate::trial::{FeeBudget, FeeTicket, Sponsor};
use glyphteck_delivery::local::{decode, encode};

mod plan;
mod review;
pub use plan::{ExitDeadline, ExitPlan};
pub use review::ExitReview;

fn admit_pending(node: &RegtestNode, pending: Vec<(Transaction, u64)>) -> Result<()> {
    for (tx, fee) in pending {
        node.admit(&tx, fee)?;
    }
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Step {
    pub(super) tx: Transaction,
    pub(super) fee: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Route {
    pub(super) sources: Vec<Coin>,
    pub(super) refund_blocks: u16,
    pub(super) policy: Policy,
    pub(super) steps: Vec<Step>,
    pub(super) payout: Coin,
}

impl Route {
    pub(super) fn single(
        contract: &Contract,
        source: &Coin,
        policy: Policy,
        tx: Transaction,
    ) -> Result<Self> {
        Ok(Self {
            sources: vec![source.clone()],
            refund_blocks: contract.refund_blocks,
            policy,
            payout: Coin::at(&tx, 0)?,
            steps: vec![Step {
                tx,
                fee: contract.fee(false)?,
            }],
        })
    }

    // Only the first transaction may combine independent deposits.
    // Derive every other source from the signed parent.
    fn child_source(&self, index: usize) -> Result<Coin> {
        let tx = &self.steps[index].tx;
        ensure!(tx.input.len() == 1, "expected one parent");
        let point = tx.input[0].previous_output;
        let coin = Coin::at(&self.steps[index - 1].tx, point.vout as usize)?;
        ensure!(coin.point == point, "wrong signed parent");
        Ok(coin)
    }

    pub(super) fn ticket(&self, node: &RegtestNode) -> Result<(Ticket, Vec<u8>)> {
        let bytes = encode(self)?;
        ensure!(bytes.len() <= Ticket::LIMIT);
        let ticket = Ticket(Ticket::digest(&bytes));
        ensure!(
            ticket.inspect(node, &bytes)?.unconfirmed() > 0,
            "payout already confirmed"
        );
        Ok((ticket, bytes))
    }

    pub(super) fn exit(&self, node: &RegtestNode) -> Result<Exit> {
        use crate::joint::Policy as _;
        node.with_pending(node.chain_tip()?, &[self.payout.point], |pending| {
            if let Some(exit) = self.unconfirmed(node)? {
                return Ok(exit);
            }
            let state = OutputState::observe(node, &self.payout, pending)?
                .context("missing funding or payout")?;
            Ok(Exit {
                payout: self.payout.clone(),
                confirmed: Some(state),
                blocks_before_refund: None,
                in_mempool: 0,
                pending: Vec::new(),
            })
        })
    }

    // One confirmed unspent input rules out a confirmed payout on this
    // signed path. Relay still requires every input of the selected suffix.
    fn unconfirmed(&self, node: &RegtestNode) -> Result<Option<Exit>> {
        // A confirmed split removes every refund at once. A holder can
        // use just its descendants until a reorg restores the old deposits.
        for i in (0..self.steps.len()).rev() {
            let blocks_before_refund = if i == 0 {
                let (first, others) = self.sources.split_first().context("missing funding")?;
                let Some(depth) = node.unspent_depth(first)? else {
                    return Ok(None);
                };
                let mut left = self
                    .policy
                    .blocks_before_refund(depth, self.refund_blocks)?;
                for source in others {
                    left = left.min(self.policy.closing(node, source, self.refund_blocks)?);
                }
                Some(left)
            } else {
                if !node.unspent(&self.child_source(i)?)? {
                    continue;
                }
                None
            };
            let suffix = self.steps[i..]
                .iter()
                .map(|step| (&step.tx, step.fee))
                .collect::<Vec<_>>();
            let in_mempool = node.check_relay(&suffix)?;
            return Ok(Some(Exit {
                payout: self.payout.clone(),
                confirmed: None,
                in_mempool,
                blocks_before_refund,
                pending: suffix
                    .into_iter()
                    .skip(in_mempool)
                    .map(|(tx, fee)| (tx.clone(), fee))
                    .collect(),
            }));
        }
        anyhow::bail!("empty exit path")
    }
}

/// Only this holder's signed ancestors and actual final outpoint. A new
/// branch requires another read. Relay transactions in dependency order.
pub struct Exit {
    pub payout: Coin,
    /// Present once the payout confirms, including its possible later use.
    pub confirmed: Option<OutputState>,
    /// Confirm the root within this many blocks to avoid a refund race.
    /// None once the root has confirmed on this branch.
    pub blocks_before_refund: Option<u32>,
    /// Signed ancestors already in the local mempool. They still need confirmation.
    pub in_mempool: usize,
    /// Newly relayable suffix, in dependency order.
    pub pending: Vec<(Transaction, u64)>,
}

impl Exit {
    pub fn unconfirmed(&self) -> usize {
        self.in_mempool + self.pending.len()
    }
}

/// Retain this digest on a second device, independently of the package.
/// Sharing the package gives its holder the ability to force early
/// publication and reveals the branch's outputs. It grants no signing key.
#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct Ticket(pub [u8; 32]);

impl Ticket {
    pub(super) const LIMIT: usize = 64 * 1024;

    fn digest(bytes: &[u8]) -> [u8; 32] {
        hash_domain(b"signed-exit/v3", &[bytes])
    }

    /// A watch-only device needs the out-of-band digest and the public
    /// signed path. Always ask the current node which suffix is outstanding.
    pub fn inspect(&self, node: &RegtestNode, bytes: &[u8]) -> Result<Exit> {
        self.route(bytes)?.exit(node)
    }

    /// Prepay one child of this exact anchored root. A second device can
    /// relay it later without the deposit, recipient or fee keys.
    pub fn sponsor(
        &self,
        node: &RegtestNode,
        bytes: &[u8],
        payer: Sponsor,
        budget: &FeeBudget<'_>,
        rate: u64,
    ) -> Result<(FeeTicket, Vec<u8>)> {
        let route = self.route(bytes)?;
        ensure!(
            route.exit(node)?.blocks_before_refund.is_some(),
            "root already confirmed"
        );
        let root = &route.steps[0];
        let (child, fee) = payer.boost_root(budget, &root.tx, root.fee, rate)?;
        FeeTicket::issue(
            node,
            route.sources,
            Some((route.policy, route.refund_blocks)),
            (&root.tx, root.fee),
            (&child, fee),
            budget,
        )
    }

    fn route(&self, bytes: &[u8]) -> Result<Route> {
        ensure!(
            bytes.len() <= Self::LIMIT && Self::digest(bytes) == self.0,
            "wrong signed path"
        );
        let route: Route = decode(bytes)?;
        ensure!(encode(&route)? == bytes, "noncanonical exit path");
        ensure!((1..=4).contains(&route.steps.len()), "wrong path depth");
        ensure!(
            (1..=16).contains(&route.sources.len()),
            "wrong deposit count"
        );
        route.steps[0].check(&route.sources, Some(route.refund_blocks))?;
        for i in 1..route.steps.len() {
            route.steps[i].check(&[route.child_source(i)?], None)?;
        }
        let last = &route.steps.last().context("missing exit")?.tx;
        ensure!(
            Coin::at(last, route.payout.point.vout as usize)? == route.payout,
            "wrong final payout"
        );
        Ok(route)
    }

    /// Relay only a missing, exact signed suffix. Each call starts from the
    /// selected chain and mempool. A partial submission, eviction or reorg
    /// requires a fresh inspection. No confirmation is implied by admission.
    pub fn relay(&self, node: &RegtestNode, bytes: &[u8]) -> Result<Exit> {
        let state = self.inspect(node, bytes)?;
        admit_pending(node, state.pending)?;
        self.inspect(node, bytes)
    }
}

#[cfg(test)]
#[path = "../../tests/rounds/fees.rs"]
mod fees;
