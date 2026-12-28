//! Pre-signed payouts from one or more stock regtest deposits.
//!
//! Each contributor gets a separate timed refund from the moment their
//! output confirms, even if another contribution never arrives. Each payee
//! signs all the root inputs together, and only its own descendants, from
//! the leaves up. No refund survives confirmation of the shared root.
//! A payout is conditional until the holder has a checked, complete path.
//! The paths use ECDSA. Signing peers learn the final payouts.

use super::exit::{Route, Step};
use super::*;
use crate::{
    clearing::claim,
    ledger::{Envelope, Payout},
    settlement::check_collection,
};
use bitcoin::{OutPoint, consensus::serialize};
use glyphteck_delivery::{
    local::{decode, encode},
    recovery::Backup,
};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Shape {
    Flat,
    Binary,
    /// Balanced groups at the root. A member can collect by confirming
    /// the common root and one group, leaving the other groups unspent.
    Groups(usize),
    /// The same number of groups, each with the same number of payouts.
    /// A child can only pay a single denomination. Its balance therefore
    /// discloses that denomination to anyone who knows the agreement.
    EqualGroups(usize),
    /// Two distinct amounts per child, equally frequent and each paid at
    /// least twice. The group total alone must admit another pair of values.
    TwoAmounts(usize),
}

impl Shape {
    /// Supported fee and disclosure choices before the payout amounts are known.
    pub fn layouts(count: usize) -> impl Iterator<Item = Self> {
        [Self::Flat, Self::Binary]
            .into_iter()
            .chain((2..=count / 2).map(Self::Groups))
            .chain(
                (2..=count / 2)
                    .filter(move |&g| count.is_multiple_of(g))
                    .map(Self::EqualGroups),
            )
            .chain(
                (2..=count / 4)
                    .filter(move |&g| count.is_multiple_of(2 * g))
                    .map(Self::TwoAmounts),
            )
    }
}

/// Only the common root faces the refund deadline. Both options prepay
/// the ordinary split fees. A non-dust anchor permits an optional child
/// without changing a signed path or requiring a fee wallet to exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RootFee {
    Fixed,
    Anchor,
}

impl RootFee {
    pub(crate) fn output(self) -> Option<TxOut> {
        match self {
            Self::Fixed => None,
            Self::Anchor => {
                let script_pubkey = ScriptBuf::new_p2a();
                Some(TxOut {
                    value: script_pubkey.minimal_non_dust(),
                    script_pubkey,
                })
            }
        }
    }

    pub fn anchor_sats(self) -> u64 {
        self.output().map_or(0, |o| o.value.to_sat())
    }
}

/// Cost and payout disclosure when this member publishes first.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PathCost {
    pub fee_sats: u64,
    pub transactions: usize,
    /// Number of beneficiaries behind each remaining output, in sorted
    /// order, assuming a known roster and graph. One means an individual
    /// payout. Larger amounts include fees for the remaining splits.
    pub visible_partition: Vec<usize>,
}

impl PathCost {
    pub fn public_payouts(&self) -> usize {
        self.visible_partition.iter().filter(|&&n| n == 1).count()
    }
}

/// Only the pre-signed split steps. Excludes funding, refund and sweeps.
/// A shared ancestor is paid exactly once when everyone exits.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct Budget {
    pub shape: Shape,
    pub all_fee_sats: u64,
    /// Locked in an anyone-can-spend output, separately from miner fees.
    pub anchor_sats: u64,
    pub all_transactions: usize,
    pub signatures: usize,
    /// Lower bound for other individual payouts with the same amount
    /// in the very transaction that first publishes a member's payout.
    pub guaranteed_other_payouts: usize,
    /// One position per member, in canonical recipient order.
    pub first: Vec<PathCost>,
}

/// Private to each cosigner. The ceiling applies to every possible first
/// exit, including amounts implied by a known equal-group layout. The
/// minimum counts other equal payouts in this signer's own transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisclosureLimits {
    pub max_amounts: usize,
    pub min_others: usize,
}

impl DisclosureLimits {
    fn check(self, amounts: usize, others: usize) -> Result<()> {
        ensure!(
            amounts <= self.max_amounts,
            "split discloses too many payout amounts"
        );
        ensure!(
            others >= self.min_others,
            "too few matching payouts in this transaction"
        );
        Ok(())
    }
}

impl Budget {
    /// Largest number of payout amounts disclosed on any first path by
    /// the layout alone. With the equal-amount rule the root already gives
    /// each denomination from the group value, fee and width. Extra
    /// information can reveal more in an unrestricted split.
    pub fn max_disclosed_amounts(&self) -> usize {
        match self.shape {
            Shape::EqualGroups(_) => self.first.len(),
            _ => self
                .first
                .iter()
                .map(PathCost::public_payouts)
                .max()
                .unwrap_or(0),
        }
    }

    /// A price is eligible only if every first exit meets both limits.
    /// Each wallet must still check the actual transaction before signing.
    pub fn meets_limits(&self, limits: DisclosureLimits) -> bool {
        limits
            .check(self.max_disclosed_amounts(), self.guaranteed_other_payouts)
            .is_ok()
    }
}

/// Each funder controls a separate recovery key and authenticates the
/// destination before locking any bitcoin. Keep this key off the cosigner.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Refund {
    pub key: PublicKey,
    pub recovery: [u8; 32],
}

/// Fresh per-round cosigner and separately authenticated P2WSH payout.
/// Every funder must also be a cosigner. A payee need not contribute.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pub cosigner: PublicKey,
    pub recipient: [u8; 32],
}

pub struct Plan {
    shape: Shape,
    members: Vec<Member>,
    refunds: Vec<Refund>,
    delay: u16,
    root: Split,
}

struct Split {
    group: Vec<usize>,
    scripts: Vec<ScriptBuf>,
    children: Vec<Split>,
    fee: u64,
    root_fee: RootFee,
}

fn split_tx(points: impl IntoIterator<Item = OutPoint>, outputs: Vec<TxOut>) -> Transaction {
    let mut tx = spending(OutPoint::null(), outputs);
    tx.input = points
        .into_iter()
        .map(|previous_output| bitcoin::TxIn {
            previous_output,
            ..Default::default()
        })
        .collect();
    tx
}

impl Split {
    fn make(
        shape: Shape,
        members: &[Member],
        group: Vec<usize>,
        refund: Option<(&[Refund], u16, RootFee)>,
    ) -> Result<Self> {
        if group.len() == 1 {
            return Ok(Self {
                group,
                scripts: vec![],
                children: vec![],
                fee: 0,
                root_fee: RootFee::Fixed,
            });
        }
        let keys = group
            .iter()
            .map(|&slot| members[slot].cosigner)
            .collect::<Vec<_>>();
        let scripts = if let Some((refunds, delay, _)) = refund {
            refunds
                .iter()
                .map(|r| cooperative_script(&keys, Some((r.key, delay, Release::Mutual))))
                .collect::<Vec<_>>()
        } else {
            vec![cooperative_script(&keys, None)]
        };
        let (width, child_shape) = match shape {
            Shape::Flat => (group.len(), Shape::Flat),
            Shape::Binary => (2, Shape::Binary),
            Shape::Groups(groups) | Shape::EqualGroups(groups) | Shape::TwoAmounts(groups) => {
                // Every first exit should reach exactly one group of
                // payouts. A singleton at the root would expose an extra
                // beneficiary whenever any other member exits.
                ensure!(
                    (2..=group.len() / 2).contains(&groups),
                    "invalid group count"
                );
                if matches!(shape, Shape::EqualGroups(_) | Shape::TwoAmounts(_)) {
                    ensure!(
                        group.len().is_multiple_of(groups),
                        "uneven denomination groups"
                    );
                }
                if let Shape::TwoAmounts(_) = shape {
                    let width = group.len() / groups;
                    ensure!(
                        width >= 4 && width.is_multiple_of(2),
                        "need two repeated amounts per group"
                    );
                }
                (groups, Shape::Flat)
            }
        };
        let boundary = |i| (i * group.len()) / width;
        let children = (0..width)
            .map(|i| {
                Self::make(
                    child_shape,
                    members,
                    group[boundary(i)..boundary(i + 1)].to_vec(),
                    None,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        let root_fee = refund.map_or(RootFee::Fixed, |(_, _, fee)| fee);
        let mut outputs = vec![pay([0; 32], 0); children.len()];
        outputs.extend(root_fee.output());
        let mut tx = split_tx(scripts.iter().map(|_| OutPoint::null()), outputs);
        for (input, script) in tx.input.iter_mut().zip(&scripts) {
            input.witness = witness(script, refund.is_some(), &vec![vec![0; 73]; group.len()]);
        }
        Ok(Self {
            group,
            scripts,
            children,
            fee: RATE * tx.vsize() as u64,
            root_fee,
        })
    }

    fn total_fee(&self) -> u64 {
        self.fee + self.children.iter().map(Self::total_fee).sum::<u64>()
    }

    fn reserve(&self) -> u64 {
        self.total_fee() + self.root_fee.anchor_sats()
    }

    fn measure(&self, budget: &mut Budget, mut path: PathCost) {
        if self.children.is_empty() {
            path.visible_partition.sort_unstable();
            budget.first.push(path);
            return;
        }
        budget.all_transactions += 1;
        budget.signatures += self.group.len() * self.scripts.len();
        path.transactions += 1;
        path.fee_sats += self.fee;
        // The next split consumes only its own output. Every sibling
        // stays on chain, including any individual payout higher up.
        for child in &self.children {
            let mut next = path.clone();
            for branch in &self.children {
                if branch.group != child.group || branch.children.is_empty() {
                    next.visible_partition.push(branch.group.len());
                }
            }
            child.measure(budget, next);
        }
    }

    // The verified withdrawal list sums to a checked, bounded principal.
    fn output(&self, payouts: &[Payout]) -> TxOut {
        if self.children.is_empty() {
            let p = payouts[self.group[0]];
            return pay(p.recipient, p.sats);
        }
        let sats = self
            .group
            .iter()
            .map(|&slot| payouts[slot].sats)
            .sum::<u64>()
            + self.reserve();
        TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: self.scripts[0].to_p2wsh(),
        }
    }

    fn drafts(&self, sources: Vec<Coin>, payouts: &[Payout], out: &mut Vec<Draft>) -> Result<()> {
        ensure!(
            !sources.is_empty() && self.scripts.len() == sources.len(),
            "wrong split inputs"
        );
        let mut available = 0u64;
        for (coin, script) in sources.iter().zip(&self.scripts) {
            ensure!(
                script.to_p2wsh() == coin.output.script_pubkey,
                "wrong split contract"
            );
            available = available
                .checked_add(coin.sats())
                .context("funding overflow")?;
        }
        let outputs = self
            .children
            .iter()
            .map(|child| child.output(payouts))
            .chain(self.root_fee.output())
            .collect();
        let tx = split_tx(sources.iter().map(|c| c.point), outputs);
        ensure!(
            tx.output
                .iter()
                .try_fold(available, |left, o| left.checked_sub(o.value.to_sat()))
                == Some(self.fee),
            "unfunded split"
        );
        let children = self
            .children
            .iter()
            .enumerate()
            .filter(|(_, child)| !child.children.is_empty())
            .map(|(i, child)| Ok((child, Coin::at(&tx, i)?)))
            .collect::<Result<Vec<_>>>()?;
        out.push(Draft {
            group: self.group.clone(),
            inputs: sources
                .into_iter()
                .zip(self.scripts.iter().cloned())
                .collect(),
            fee: self.fee,
            shares: vec![None; self.group.len()],
            tx,
        });
        for (child, coin) in children {
            child.drafts(vec![coin], payouts, out)?;
        }
        Ok(())
    }
}

fn witness(script: &bitcoin::Script, root: bool, signatures: &[Vec<u8>]) -> Witness {
    let mut stack = signatures
        .iter()
        .rev()
        .map(Vec::as_slice)
        .collect::<Vec<_>>();
    if root {
        stack.push(&[1]);
    }
    stack.push(script.as_bytes());
    Witness::from_slice(&stack)
}

/// A funded book may only accept private transfers followed by one close.
/// The book never creates an additional right against the ordinary round.
pub struct Book {
    plan: Plan,
    funding: Funding,
    ledger: Ledger,
}

struct Funding {
    locks: Vec<Lock>,
    refund_blocks: u16,
    policy: Policy,
}

impl Funding {
    fn ready(&self, node: &RegtestNode) -> Result<u32> {
        let tip = node.height()?;
        for lock in &self.locks {
            let deadline = lock
                .height
                .checked_add(u32::from(self.refund_blocks))
                .context("refund height overflow")?;
            ensure!(
                self.policy.ready(node, &lock.coin, lock.height, deadline)? == tip,
                "chain moved during funding check"
            );
        }
        Ok(tip)
    }
}

// For two different amounts a < b with the same multiplicity, the group
// balance reveals a + b. Moving one sat inward preserves distinct amounts
// if b - a >= 3. Otherwise the only direction left is outward, which must
// leave the smaller payout collectable. This uses no external invoice data.
fn ambiguous_pair(a: u64, b: u64) -> bool {
    let low = a.min(b);
    let gap = a.abs_diff(b);
    gap != 0
        && (gap >= 3
            || low
                .checked_sub(1)
                .is_some_and(|n| check_collection(n).is_ok()))
}

// A maximum of 16 holders and at least two copies per amount leave at
// most eight bundles (105 possible complete pairings). Search in payout
// script order so the first plausible pair cannot strand a later bundle.
fn pair_bundles(bundles: &[&[usize]], payouts: &[Payout]) -> Option<Vec<Vec<usize>>> {
    let Some((&first, rest)) = bundles.split_first() else {
        return Some(Vec::new());
    };
    for (i, &second) in rest.iter().enumerate() {
        if !ambiguous_pair(payouts[first[0]].sats, payouts[second[0]].sats) {
            continue;
        }
        let mut remaining = rest.to_vec();
        remaining.remove(i);
        if let Some(mut groups) = pair_bundles(&remaining, payouts) {
            let mut group = [first, second].concat();
            group.sort_unstable();
            groups.push(group);
            return Some(groups);
        }
    }
    None
}

impl Plan {
    /// Register the signing roster and the refund roster separately. Do
    /// not give a coordinator a list matching beneficiaries to deposits.
    /// Only the wallet preparing a deposit needs its own correspondence.
    pub fn new(
        shape: Shape,
        mut members: Vec<Member>,
        mut refunds: Vec<Refund>,
        delay: u16,
        root_fee: RootFee,
    ) -> Result<Self> {
        ensure!(
            (2..=16).contains(&members.len()) && delay > 0,
            "invalid exit group"
        );
        ensure!(
            (1..=members.len()).contains(&refunds.len()),
            "invalid funder count"
        );
        // Funding scripts and fee remainders follow fresh refund keys.
        // Input position must not identify a payout or its subtree.
        members.sort_unstable_by_key(|m| m.recipient);
        refunds.sort_unstable_by_key(|r| r.key.serialize());
        let mut keys = HashSet::new();
        let mut recipients = HashSet::new();
        for m in &members {
            ensure!(
                keys.insert(m.cosigner) && recipients.insert(m.recipient),
                "reused exit key"
            );
        }
        for r in &refunds {
            ensure!(
                keys.insert(r.key) && recipients.insert(r.recovery),
                "reused refund key"
            );
        }
        let root = Split::make(
            shape,
            &members,
            (0..members.len()).collect(),
            Some((&refunds, delay, root_fee)),
        )?;
        ensure!(
            root.scripts
                .iter()
                .all(|s| recipients.insert(s.wscript_hash().to_byte_array())),
            "reused funding script"
        );
        Ok(Self {
            shape,
            members,
            refunds,
            delay,
            root,
        })
    }

    pub fn split_fees(&self) -> u64 {
        self.root.total_fee()
    }

    /// Same scripts and conservative signature sizes as the actual funding
    /// agreement. Fees come from the signed templates. Visibility includes
    /// both individual payouts and the remaining group balances.
    pub fn budget(&self) -> Budget {
        let mut result = Budget {
            shape: self.shape,
            all_fee_sats: self.split_fees(),
            anchor_sats: self.root.root_fee.anchor_sats(),
            all_transactions: 0,
            signatures: 0,
            guaranteed_other_payouts: self.guaranteed_other_payouts(),
            first: Vec::with_capacity(self.members.len()),
        };
        self.root.measure(&mut result, PathCost::default());
        result
    }

    /// This is a count of outputs. Ownership can overlap. The ordinary
    /// layouts accept arbitrary amounts, including unique ones.
    pub fn guaranteed_other_payouts(&self) -> usize {
        match self.shape {
            Shape::EqualGroups(groups) => self.members.len() / groups - 1,
            Shape::TwoAmounts(groups) => self.members.len() / groups / 2 - 1,
            _ => 0,
        }
    }

    /// Funding fixes the roster, refund paths, child widths and fees.
    /// The verified claims determine which cosigners share a child.
    /// Never reorder the keys in an already funded input.
    fn closing_drafts(&mut self, coins: Vec<Coin>, payouts: &[Payout]) -> Result<Vec<Draft>> {
        ensure!(
            payouts.len() == self.members.len()
                && payouts
                    .iter()
                    .zip(&self.members)
                    .all(|(p, m)| p.recipient == m.recipient),
            "wrong recipients"
        );
        if let Shape::EqualGroups(groups) | Shape::TwoAmounts(groups) = self.shape {
            let copies = self.guaranteed_other_payouts() + 1;
            let mut order = self.root.group.clone();
            order.sort_unstable_by_key(|&i| (payouts[i].sats, i));
            let mut bundles = order.chunks_exact(copies).collect::<Vec<_>>();
            ensure!(
                bundles.iter().all(|slots| slots
                    .iter()
                    .all(|&i| payouts[i].sats == payouts[slots[0]].sats)),
                "unmatched payout denomination"
            );
            bundles.sort_unstable_by_key(|slots| slots[0]);
            let slots = if let Shape::TwoAmounts(_) = self.shape {
                pair_bundles(&bundles, payouts)
                    .context("no compatible pair of withdrawal amounts")?
            } else {
                bundles.into_iter().map(<[usize]>::to_vec).collect()
            };
            ensure!(slots.len() == groups, "wrong payout group count");
            let mut children = slots
                .into_iter()
                .map(|slots| Split::make(Shape::Flat, &self.members, slots, None))
                .collect::<Result<Vec<_>>>()?;
            // Order children by their first payout script, not by value.
            children.sort_unstable_by_key(|child| child.group[0]);
            ensure!(
                children.len() == self.root.children.len()
                    && children
                        .iter()
                        .zip(&self.root.children)
                        .all(|(a, b)| a.group.len() == b.group.len() && a.reserve() == b.reserve()),
                "changed funding budget"
            );
            self.root.children = children;
        }
        let mut drafts = Vec::new();
        self.root.drafts(coins, payouts, &mut drafts)?;
        Ok(drafts)
    }

    /// A funder checks its own exact signing key, payout and refund
    /// before locking funds. Every split still requires every root signer.
    pub fn funding(&self, member: Member, refund: Refund, principal: u64) -> Result<TxOut> {
        ensure!(
            self.members.contains(&member),
            "funder missing from signing roster"
        );
        let slot = self
            .refunds
            .iter()
            .position(|r| *r == refund)
            .context("unknown refund")?;
        self.funding_output(slot, principal)
    }

    fn funding_output(&self, slot: usize, principal: u64) -> Result<TxOut> {
        let amount = principal
            .checked_add(self.reserve(slot))
            .context("fee overflow")?;
        ensure!(
            amount <= Amount::MAX_MONEY.to_sat(),
            "invalid funding amount"
        );
        check_collection(principal)?;
        // A failed round must leave a collectable recovery output as well.
        let refund = self.return_path(slot)?.template(OutPoint::null(), amount)?;
        check_collection(refund.output[0].value.to_sat())?;
        Ok(TxOut {
            value: Amount::from_sat(amount),
            script_pubkey: self.root.scripts[slot].to_p2wsh(),
        })
    }

    fn reserve(&self, slot: usize) -> u64 {
        let total = self.root.reserve();
        let n = self.root.scripts.len() as u64;
        total / n + u64::from((slot as u64) < total % n)
    }

    fn return_path(&self, slot: usize) -> Result<refund::Terms> {
        let owner = self.refunds.get(slot).context("unknown refund")?;
        Ok(refund::Terms {
            script: self.root.scripts[slot].clone(),
            key: owner.key,
            delay: self.delay,
            destination: owner.recovery,
        })
    }

    fn refund_terms(&self, coin: &Coin) -> Result<refund::Terms> {
        let slot = self
            .root
            .scripts
            .iter()
            .position(|s| s.to_p2wsh() == coin.output.script_pubkey)
            .context("wrong refund source")?;
        let principal = coin
            .sats()
            .checked_sub(self.reserve(slot))
            .context("unfunded exit")?;
        ensure!(
            self.funding_output(slot, principal)? == coin.output,
            "wrong refund source"
        );
        self.return_path(slot)
    }

    /// No other deposit, signature, payment proof or data service is
    /// required. Prepare immediately. A refund competes with a complete
    /// but unconfirmed root once the individual relative delay expires.
    pub fn refund(&self, coin: &Coin, key: &SecretKey) -> Result<Transaction> {
        self.refund_terms(coin)?.sign(coin, key)
    }

    pub fn retain_refund(
        &self,
        backup: &Backup,
        source: &Coin,
        tx: &Transaction,
    ) -> Result<(RefundTicket, Vec<u8>)> {
        self.refund_terms(source)?.retain(backup, source, tx)
    }

    /// Match deposits by script, never by arrival order. The first
    /// possible refund sets the deadline for the entire group.
    pub fn open(
        self,
        node: &RegtestNode,
        policy: Policy,
        mut deposits: Vec<(Lock, DepositBody)>,
    ) -> Result<Book> {
        ensure!(
            deposits.len() == self.root.scripts.len(),
            "wrong number of deposits"
        );
        let mut locks = Vec::with_capacity(deposits.len());
        let mut credits = Vec::with_capacity(deposits.len());
        let mut available = 0u64;
        let mut domain = b"group exit/v2".to_vec();
        domain.extend(encode(&(
            self.shape,
            self.delay,
            self.root.root_fee,
            self.members.len(),
            self.root.scripts.len(),
        ))?);
        for m in &self.members {
            domain.extend(m.cosigner.serialize());
            domain.extend(m.recipient);
        }
        for (i, refund) in self.refunds.iter().enumerate() {
            let script = self.root.scripts[i].to_p2wsh();
            let at = deposits
                .iter()
                .position(|(l, _)| l.coin.output.script_pubkey == script)
                .context("missing contribution")?;
            let (lock, credit) = deposits.swap_remove(at);
            ensure!(
                lock.coin.output == self.funding_output(i, credit.sats)?,
                "wrong contribution"
            );
            available = available
                .checked_add(lock.coin.sats())
                .context("funding overflow")?;
            ensure!(available <= Amount::MAX_MONEY.to_sat(), "invalid total");
            domain.extend(serialize(&lock.coin.point));
            domain.extend(serialize(&lock.coin.output));
            domain.extend(refund.recovery);
            domain.extend(hash_domain(b"credit", &[&credit.encode()?]));
            locks.push(lock);
            credits.push(credit);
        }
        let funding = Funding {
            locks,
            refund_blocks: self.delay,
            policy,
        };
        let tip = funding.ready(node)?;
        let mut credits = credits.into_iter();
        let first = credits.next().context("no credit")?;
        let mut ledger = Ledger::open(
            funding.locks[0].coin.point,
            first,
            crate::verifier_schedule()?,
        )?;
        for credit in credits {
            ledger.apply_at(tip, &Envelope::Deposit(credit))?;
        }
        let mut commitments = HashSet::new();
        ensure!(
            ledger
                .notes()
                .iter()
                .all(|n| commitments.insert(n.commitment)),
            "duplicate credit"
        );
        check_collection(ledger.balance() / self.members.len() as u64)?;
        ledger.bind_payments(&domain);
        Ok(Book {
            plan: self,
            funding,
            ledger,
        })
    }
}

impl Book {
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }
    pub fn apply(&mut self, node: &RegtestNode, window: &PaymentWindow) -> Result<()> {
        let tip = self.funding.ready(node)?;
        window.apply(&mut self.ledger, tip)
    }

    /// Every participant replays the private history and verifies the
    /// withdrawal proofs locally before any signature request is possible.
    pub fn close(mut self, node: &RegtestNode, withdrawals: &[Envelope]) -> Result<Session> {
        let tip = self.funding.ready(node)?;
        let mut payouts = Vec::new();
        for group in withdrawals {
            for spend in group.spends() {
                ensure!(spend.anchor == self.ledger.tree().len(), "stale exit");
                let p = claim(spend)?;
                check_collection(p.sats)?;
                payouts.push(p);
            }
        }
        payouts.sort_unstable_by_key(|p| p.recipient);
        self.ledger.apply_spends(tip, withdrawals)?;
        ensure!(
            self.ledger.balance() == 0 && self.ledger.spent_count() == self.ledger.notes().len(),
            "unclosed private ledger"
        );
        Session::prepare(self.plan, self.funding, payouts)
    }
}

struct Draft {
    group: Vec<usize>,
    inputs: Vec<(Coin, ScriptBuf)>,
    tx: Transaction,
    fee: u64,
    shares: Vec<Option<Signatures>>,
}

impl Draft {
    fn offset(&self, slot: usize) -> Result<usize> {
        self.group
            .iter()
            .position(|&i| i == slot)
            .context("wrong cosigner group")
    }
    fn complete(&self) -> bool {
        self.tx.input.iter().all(|i| !i.witness.is_empty())
    }
    fn messages(&self) -> Result<Vec<Message>> {
        self.inputs
            .iter()
            .enumerate()
            .map(|(at, (coin, script))| input_message(&self.tx, at, script, coin))
            .collect()
    }
}

// One cosigner signs each input of this branch. No subset advances it.
type Signatures = Vec<Vec<u8>>;

/// Public within this group. The transaction digest authenticates the
/// funding outpoint, amounts, next scripts, fee and complete output order.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Approval {
    branch: usize,
    member: usize,
    signatures: Signatures,
}

pub struct Session {
    funding: Funding,
    max_disclosed_amounts: usize,
    members: Vec<Member>,
    payouts: Vec<Payout>,
    drafts: Vec<Draft>,
}

/// Compare only actual enrolled payouts in the transaction that reveals
/// the invoice. A sibling reserve or fee anchor with the same value cannot
/// provide cover. No assumption about independent ownership is possible.
fn matching_payouts(payouts: &[Payout], payment: &Transaction, invoice: Payout) -> Result<usize> {
    ensure!(
        payment
            .output
            .contains(&pay(invoice.recipient, invoice.sats)),
        "missing payout"
    );
    let count = payouts
        .iter()
        .filter(|p| {
            p.recipient != invoice.recipient
                && p.sats == invoice.sats
                && payment.output.contains(&pay(p.recipient, p.sats))
        })
        .count();
    Ok(count)
}

impl Session {
    fn prepare(mut plan: Plan, funding: Funding, payouts: Vec<Payout>) -> Result<Self> {
        let drafts = plan.closing_drafts(
            funding.locks.iter().map(|l| l.coin.clone()).collect(),
            &payouts,
        )?;
        // Recompute after assigning the actual groups. This is never a
        // number supplied by a coordinator or copied from a price quote.
        Ok(Self {
            max_disclosed_amounts: plan.budget().max_disclosed_amounts(),
            funding,
            members: plan.members,
            payouts,
            drafts,
        })
    }

    fn member(&self, invoice: Payout) -> Result<usize> {
        self.payouts
            .iter()
            .position(|&p| p == invoice)
            .context("not the agreed invoice")
    }
    fn path(&self, slot: usize) -> impl DoubleEndedIterator<Item = (usize, &Draft)> {
        self.drafts
            .iter()
            .enumerate()
            .filter(move |(_, d)| d.group.contains(&slot))
    }
    /// Check the whole layout and the exact transaction revealing this
    /// invoice. Return the number of other equal payouts on that transaction.
    pub fn review(&self, invoice: Payout, limits: DisclosureLimits) -> Result<usize> {
        let member = self.member(invoice)?;
        let (_, last) = self.path(member).next_back().context("missing payout")?;
        let others = matching_payouts(&self.payouts, &last.tx, invoice)?;
        limits.check(self.max_disclosed_amounts, others)?;
        Ok(others)
    }

    fn ready(&self, node: &RegtestNode) -> Result<()> {
        self.funding.ready(node)?;
        Ok(())
    }

    /// Return the next signature to share, only after the holder has all
    /// signed descendants on its own path. A fresh ECDSA key has one
    /// durable decision for this entire path. A retry can only repeat it.
    pub fn approve(
        &self,
        node: &RegtestNode,
        invoice: Payout,
        limits: DisclosureLimits,
        key: &Backup,
    ) -> Result<Option<Approval>> {
        self.review(invoice, limits)?;
        let member = self.member(invoice)?;
        let Some((branch, d)) = self.path(member).rev().find(|(_, d)| !d.complete()) else {
            return Ok(None);
        };
        if d.shares[d.offset(member)?].is_some() {
            return Ok(None);
        }
        self.ready(node)?;
        let record = key.reopen()?;
        let expected = self.members[member].cosigner;
        let sk = SecretKey::from_slice(&record.recover()?)?;
        ensure!(
            PublicKey::from_secret_key(&Secp256k1::new(), &sk) == expected,
            "wrong signing key"
        );
        let path = self
            .path(member)
            .map(|(i, d)| Ok((i, d.messages()?)))
            .collect::<Result<Vec<_>>>()?;
        let mut intent = b"group-exit/v2".to_vec();
        intent.extend(expected.serialize());
        for (index, messages) in &path {
            intent.extend(u32::try_from(*index)?.to_le_bytes());
            intent.extend(u32::try_from(messages.len())?.to_le_bytes());
            for m in messages {
                intent.extend_from_slice(m.as_ref());
            }
        }
        let decisions = record.decide(&intent, |bytes| {
            let sk = SecretKey::from_slice(bytes)?;
            let secp = Secp256k1::new();
            ensure!(
                PublicKey::from_secret_key(&secp, &sk) == expected,
                "wrong signing key"
            );
            let shares = path
                .iter()
                .map(|(_, messages)| {
                    messages
                        .iter()
                        .map(|m| Signature::sighash_all(secp.sign_ecdsa(m, &sk)).to_vec())
                        .collect::<Signatures>()
                })
                .collect::<Vec<_>>();
            encode(&shares)
        })?;
        let shares: Vec<Signatures> = decode(&decisions)?;
        ensure!(shares.len() == path.len(), "incomplete decision");
        let at = path
            .iter()
            .position(|(id, _)| *id == branch)
            .context("unknown branch")?;
        if branch == 0 {
            // Recovery must work even when a peer broadcasts the root but
            // never sends the assembled root transaction back to us.
            let route = self.route(member)?;
            let slot = encode(&invoice)?;
            let saved: Route = record.remember("exit", &slot, || self.route(member))?;
            ensure!(encode(&saved)? == encode(&route)?, "different descendants");
        }
        Ok(Some(Approval {
            branch,
            member,
            signatures: shares[at].clone(),
        }))
    }

    /// Each participant independently verifies every share. Native SegWit
    /// keeps child outpoints stable while these witnesses are assembled.
    pub fn receive(&mut self, share: &Approval) -> Result<()> {
        let slot = share.member;
        let m = self.members.get(slot).context("unknown cosigner")?;
        let (branch, draft) = self
            .path(slot)
            .rev()
            .find(|(_, d)| !d.complete())
            .context("path already signed")?;
        ensure!(branch == share.branch, "sign descendants first");
        let offset = draft.offset(slot)?;
        ensure!(draft.shares[offset].is_none(), "repeated signature");
        ensure!(
            share.signatures.len() == draft.inputs.len(),
            "incomplete input set"
        );
        let secp = Secp256k1::verification_only();
        for (message, bytes) in draft.messages()?.iter().zip(&share.signatures) {
            verify_signature(&secp, message, &m.cosigner, bytes)?;
        }
        let draft = &mut self.drafts[branch];
        draft.shares[offset] = Some(share.signatures.clone());
        if let Some(shares) = draft
            .shares
            .iter()
            .map(Option::as_ref)
            .collect::<Option<Vec<_>>>()
        {
            for (i, (input, (_, script))) in
                draft.tx.input.iter_mut().zip(&draft.inputs).enumerate()
            {
                let signatures = shares.iter().map(|s| s[i].clone()).collect::<Signatures>();
                input.witness = witness(script, branch == 0, &signatures);
            }
            ensure!(
                RATE * draft.tx.vsize() as u64 <= draft.fee,
                "unfunded split"
            );
        }
        Ok(())
    }

    fn route(&self, member: usize) -> Result<Route> {
        let invoice = self.payouts[member];
        let mut steps = Vec::new();
        for (branch, d) in self.path(member) {
            ensure!(branch == 0 || d.complete(), "missing exit approval");
            steps.push(Step {
                tx: d.tx.clone(),
                fee: d.fee,
            });
        }
        let last = &steps.last().context("missing exit")?.tx;
        let payout = pay(invoice.recipient, invoice.sats);
        let slot = last
            .output
            .iter()
            .position(|o| o == &payout)
            .context("missing payout")?;
        Ok(Route {
            sources: self
                .funding
                .locks
                .iter()
                .map(|lock| lock.coin.clone())
                .collect(),
            refund_blocks: self.funding.refund_blocks,
            policy: self.funding.policy,
            payout: Coin::at(last, slot)?,
            steps,
        })
    }

    /// Complete the already retained path after the node checks every
    /// split. Refuse to acknowledge payment before the root arrives.
    pub fn retain(&self, node: &RegtestNode, invoice: Payout, key: &Backup) -> Result<()> {
        self.ready(node)?;
        let member = self.member(invoice)?;
        ensure!(self.drafts[0].complete(), "incomplete group");
        let route = self.route(member)?;
        ensure!(
            route.exit(node)?.unconfirmed() == route.steps.len(),
            "funding changed"
        );
        let slot = encode(&invoice)?;
        let record = key.reopen()?;
        let mut saved: Route =
            record.remember("exit", &slot, || anyhow::bail!("no approved branch"))?;
        let root = &self.drafts[0].tx;
        ensure!(
            saved.steps[0].tx.compute_txid() == root.compute_txid(),
            "changed root"
        );
        saved.steps[0].tx = root.clone();
        ensure!(encode(&saved)? == encode(&route)?, "different signed path");
        let confirmed: Transaction = record.remember("root", &slot, || Ok(root.clone()))?;
        ensure!(confirmed == *root, "different root");
        Ok(())
    }
}

impl Route {
    fn load(node: &RegtestNode, source: OutPoint, invoice: Payout, key: &Backup) -> Result<Self> {
        let record = key.reopen()?;
        let slot = encode(&invoice)?;
        let mut route: Route =
            record.remember("exit", &slot, || anyhow::bail!("no retained path"))?;
        ensure!(
            route.sources.iter().any(|coin| coin.point == source)
                && route.payout.output == pay(invoice.recipient, invoice.sats),
            "different exit"
        );
        // The same durable slot handles a direct handoff and a signature
        // learned from a bitcoin node. Keep it even if its block is detached.
        let root: Transaction = record.remember("root", &slot, || route.observed_root(node))?;
        let initial = route.steps.first_mut().context("empty path")?;
        ensure!(
            root.compute_txid() == initial.tx.compute_txid(),
            "changed root"
        );
        initial.tx = root;
        Ok(route)
    }

    /// Learn an already broadcast root only from the local validating
    /// node. A peer's refund or a different spend cannot fill this slot.
    /// Use the current confirmed spend or its exact mempool replacement.
    fn observed_root(&self, node: &RegtestNode) -> Result<Transaction> {
        let original = &self.steps.first().context("empty path")?.tx;
        let source = self.sources.first().context("empty root")?;
        let point = source.point;
        let approved = |tx: &Transaction| -> Result<Transaction> {
            ensure!(
                tx.compute_txid() == original.compute_txid()
                    && tx.input.iter().all(|input| !input.witness.is_empty()),
                "different root spend"
            );
            Ok(tx.clone())
        };
        match node.coin_history(source)? {
            glyphteck_regtest::CoinHistory::Missing => anyhow::bail!("missing funding"),
            glyphteck_regtest::CoinHistory::Spent(tx) => approved(&tx),
            glyphteck_regtest::CoinHistory::Unspent(_) => {
                let pending = node.pending_spends(&[point])?;
                approved(pending.spender(point).context("missing signed root")?)
            }
        }
    }
}

pub fn recover(
    node: &RegtestNode,
    source: OutPoint,
    invoice: Payout,
    key: &Backup,
) -> Result<Exit> {
    Route::load(node, source, invoice, key)?.exit(node)
}

impl Ticket {
    /// Only a complete signed path can be delegated. Include already
    /// confirmed ancestors so a watcher can also handle a reorganization.
    pub fn export(
        node: &RegtestNode,
        source: OutPoint,
        invoice: Payout,
        key: &Backup,
    ) -> Result<(Self, Vec<u8>)> {
        Route::load(node, source, invoice, key)?.ticket(node)
    }
}

#[cfg(test)]
#[path = "../../tests/rounds/fanout.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/rounds/shared.rs"]
mod shared;
