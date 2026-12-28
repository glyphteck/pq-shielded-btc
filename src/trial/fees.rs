//! Give a relay one fixed, funded child. Neither the sponsor's secret nor
//! a general spending permission leaves the fee wallet. Possession of these
//! bytes permits early broadcast. An honest relay can avoid a needless fee
//! after confirmation, but cannot revoke a transaction already handed out.
use super::*;
use crate::{channel::Policy, ledger::hash_domain};
use glyphteck_delivery::local::{decode, encode};

/// Keep this approval independently of the signed package.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct FeeTicket(pub [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeStatus {
    /// Both transactions are missing.
    Ready,
    /// Only the approved child is missing.
    ParentPending,
    /// The approved child is already in this node's mempool.
    Pending,
    /// Both transactions, including both witnesses, have confirmed.
    Paid,
    /// The parent confirmed without the approved child. Do not pay now.
    Unneeded,
}

#[derive(Serialize, Deserialize)]
struct Package {
    sources: Vec<Coin>,
    close: Option<(Policy, u16)>,
    parent: Transaction,
    parent_fee: u64,
    sponsor: Coin,
    child: Transaction,
    child_fee: u64,
}

impl FeeTicket {
    // Two standard transactions plus the source coins and encoding overhead.
    const LIMIT: usize = 256 * 1024;

    fn digest(bytes: &[u8]) -> [u8; 32] {
        hash_domain(b"sponsored-package/v1", &[bytes])
    }

    // Only the approved exit and verified publication builders can issue
    // packages. The fee wallet checks its exact change and contribution.
    pub(crate) fn issue(
        node: &RegtestNode,
        sources: Vec<Coin>,
        close: Option<(Policy, u16)>,
        parent: (&Transaction, u64),
        child: (&Transaction, u64),
        budget: &FeeBudget<'_>,
    ) -> Result<(Self, Vec<u8>)> {
        let (root, parent_fee) = parent;
        ensure!(!sources.is_empty() && sources.len() == root.input.len());
        ensure!(
            root.input
                .iter()
                .zip(&sources)
                .all(|(i, s)| i.previous_output == s.point && s.point != budget.source.point)
        );
        let (tx, child_fee) = child;
        let (payer, rewards) = tx.input.split_last().context("empty fee child")?;
        ensure!(payer.previous_output == budget.source.point && !payer.witness.is_empty());
        let id = root.compute_txid();
        ensure!(!rewards.is_empty() && rewards.iter().all(|i| i.previous_output.txid == id));
        let (change, markers) = tx.output.split_first().context("missing sponsor change")?;
        ensure!(
            markers
                .iter()
                .all(|o| o.value.to_sat() == 0 && o.script_pubkey.is_op_return())
        );
        ensure!(
            destination(change)? == budget.change,
            "wrong sponsor change"
        );
        let cost = budget
            .source
            .sats()
            .checked_sub(change.value.to_sat())
            .context("negative bid")?;
        ensure!(
            cost > 0 && cost <= budget.max_sats,
            "outside sponsor budget"
        );
        let package = Package {
            sources,
            close,
            parent: root.clone(),
            parent_fee,
            sponsor: budget.source.clone(),
            child: tx.clone(),
            child_fee,
        };
        let bytes = encode(&package)?;
        ensure!(bytes.len() <= Self::LIMIT, "oversized fee package");
        ensure!(
            matches!(
                package.status(node)?,
                FeeStatus::Ready | FeeStatus::ParentPending
            ),
            "fee package no longer needed"
        );
        Ok((Self(Self::digest(&bytes)), bytes))
    }

    fn open(&self, bytes: &[u8]) -> Result<Package> {
        ensure!(
            bytes.len() <= Self::LIMIT && Self::digest(bytes) == self.0,
            "wrong fee package"
        );
        let package: Package = decode(bytes)?;
        ensure!(
            encode(&package)? == bytes && !package.sources.is_empty(),
            "invalid fee package"
        );
        Ok(package)
    }

    /// Recompute from confirmed outputs and exact mempool spends. No relay.
    pub fn inspect(&self, node: &RegtestNode, bytes: &[u8]) -> Result<FeeStatus> {
        self.open(bytes)?.status(node)
    }

    /// Relay only the missing transactions. A tip change, conflicting spend
    /// or competing witness requires another inspection.
    pub fn relay(&self, node: &RegtestNode, bytes: &[u8]) -> Result<FeeStatus> {
        let p = self.open(bytes)?;
        match p.status(node)? {
            FeeStatus::Ready => {
                node.admit_package((&p.parent, p.parent_fee), (&p.child, p.child_fee))?
            }
            FeeStatus::ParentPending => node.admit(&p.child, p.child_fee)?,
            seen => return Ok(seen),
        }
        p.status(node)
    }
}

impl Package {
    fn status(&self, node: &RegtestNode) -> Result<FeeStatus> {
        let tip = node.tip()?;
        let points = self
            .parent
            .input
            .iter()
            .chain(&self.child.input)
            .map(|i| i.previous_output)
            .collect::<Vec<_>>();
        let pool = node.pending_spends(&points)?;
        let parent_pending = pool.contains(&self.parent)?;
        let child_pending = pool.contains(&self.child)?;
        let status = if let Some(spent) = node.confirmed_spend(&self.sources[0])? {
            ensure!(
                spent == self.parent && !parent_pending,
                "different confirmed parent"
            );
            if let Some(paid) = node.confirmed_spend(&self.sponsor)? {
                ensure!(
                    paid == self.child && !child_pending,
                    "different confirmed fee spend"
                );
                FeeStatus::Paid
            } else if child_pending {
                FeeStatus::Pending
            } else {
                FeeStatus::Unneeded
            }
        } else {
            for coin in &self.sources {
                if let Some((policy, delay)) = self.close {
                    policy.closing(node, coin, delay)?;
                } else {
                    ensure!(node.unspent(coin)?, "missing publication input");
                }
            }
            ensure!(node.unspent(&self.sponsor)?, "missing fee input");
            let child = (&self.child, self.child_fee);
            if child_pending {
                ensure!(parent_pending, "missing parent");
                FeeStatus::Pending
            } else if parent_pending {
                node.check_spend(child.0, child.1)?;
                FeeStatus::ParentPending
            } else {
                node.check_package(&[(&self.parent, self.parent_fee), child])?;
                FeeStatus::Ready
            }
        };
        ensure!(
            pool == node.pending_spends(&points)? && tip == node.tip()?,
            "fee view changed"
        );
        Ok(status)
    }
}
