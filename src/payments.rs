//! Wallet-local payment windows. The coordinator knows the widths. Each
//! participant supplies exactly one shuffled submission per window.
use crate::{
    Plan,
    chain::{Chain, Opening},
    clearing::{PaymentWindow, Transcript, claim},
    joint::{Contribution, WALLET_PACKET},
    ledger::{Envelope, Ledger, Payout, RecordedNote, SpendBody, hash_domain},
    memo::{MAX_ATTACHMENT, MAX_CONTENT_TYPE, parse_public_key, public_key},
    plan::Terms,
    pqsb::{Key, Purpose},
    settlement::{Row, bind},
    sha256_hash::{ASSET, Digest, InputNote, commitment, nullifier},
    visibility::Schedule,
    wallet::{Delivery, Inbox, IncomingView, Wallet, Withdrawals},
    witness::WitnessPlan,
};
use anyhow::{Context, Result, bail, ensure};
use glyphteck_delivery::{
    local::{encode, packet},
    recovery::{Backup, Store},
};
pub(crate) use glyphteck_invoice::Inbox as Invoice;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, path::Path};
use zeroize::Zeroizing;

impl Wallet {
    pub(crate) fn payment_invoice(&self, deposit_sats: u64) -> Invoice {
        Invoice {
            owner: self.owner(),
            deposit_sats,
            encryption: public_key(&self.cold_encap_key()),
        }
    }
}

pub(crate) fn payment_with_change(invoice: &Invoice) -> Result<Delivery<'static>> {
    delivery(invoice, None, crate::memo::NoteSize::PaymentChange)
}

fn delivery<'a>(
    invoice: &Invoice,
    attachment: Option<&'a Attachment>,
    size: crate::memo::NoteSize,
) -> Result<Delivery<'a>> {
    Ok(Delivery {
        owner: invoice.owner,
        ek: parse_public_key(&invoice.encryption)?,
        size,
        attachment: attachment.map(|a| (a.content_type.as_str(), a.payload.as_slice())),
    })
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Directory {
    pub plan: Plan,
    pub invoices: Vec<Invoice>,
}

/// Names are local aliases for shuffled invoices within each deposit amount.
/// Do not put an order, note opening or attachment in a coordinator request.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Order {
    to: String,
    sats: u64,
    attachment: Option<Attachment>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Attachment {
    content_type: String,
    payload: Vec<u8>,
}

/// A private limit on this wallet's provisional principal and on new
/// activity measured from the last required deposit. The limit never
/// restricts recovery, refunds or closing an already accepted history.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WalletLimits {
    pub max_pending_sats: u64,
    pub max_age_blocks: u32,
    /// Matching claims required in addition to all of this wallet's payouts.
    pub min_other_withdrawals: usize,
}

impl WalletLimits {
    pub(crate) fn amount(self, sats: u64) -> Result<()> {
        ensure!(
            (1..=bitcoin::Amount::MAX_MONEY.to_sat()).contains(&self.max_pending_sats)
                && sats <= self.max_pending_sats,
            "outside pending payment limits"
        );
        Ok(())
    }

    fn admit(self, age: u32, window: &Window, seed: &Backup) -> Result<Option<Vec<u8>>> {
        let saved = window.saved(seed)?;
        ensure!(
            age <= self.max_age_blocks || saved.is_some(),
            "pending payment interval ended"
        );
        Ok(saved)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateOrders {
    limits: WalletLimits,
    windows: Vec<Vec<Order>>,
}

pub(crate) struct Instructions {
    directory: Directory,
    pub(crate) limits: WalletLimits,
    slot: usize,
    orders: Vec<Vec<Order>>,
    schedule: Schedule,
    pub terms: Terms,
}

impl Instructions {
    pub fn load(directory: Directory, path: &Path, wallet: &Wallet, deposit: u64) -> Result<Self> {
        let plan = &directory.plan;
        let (terms, schedule) = plan.schedule()?;
        let invoices = &directory.invoices;
        ensure!(
            invoices.len() == plan.wallets.len(),
            "incomplete invoice list"
        );
        let mut seen = HashSet::new();
        for (i, (item, account)) in invoices.iter().zip(&plan.wallets).enumerate() {
            ensure!(
                item.deposit_sats == account.deposit_sats && seen.insert(item.owner),
                "incorrect invoice"
            );
            if i > 0 && invoices[i - 1].deposit_sats == item.deposit_sats {
                ensure!(
                    invoices[i - 1].owner < item.owner,
                    "unordered invoice group"
                );
            }
            parse_public_key(&item.encryption)?;
        }
        let own = wallet.payment_invoice(deposit);
        let slot = invoices
            .iter()
            .position(|i| *i == own)
            .context("wallet's invoice missing")?;
        let PrivateOrders {
            limits,
            windows: orders,
        } = glyphteck_regtest::round::read(&plan.instructions(path, slot))?;
        limits.amount(deposit)?;
        ensure!(
            limits.min_other_withdrawals < terms.exits,
            "impossible withdrawal minimum"
        );
        ensure!(
            orders.len() == plan.windows.len(),
            "one entry per window required"
        );
        ensure!(
            deposit > 0 || orders[0].is_empty(),
            "first sender has no deposit"
        );
        for (step, group) in orders.iter().enumerate() {
            if group.is_empty() {
                continue;
            }
            let amounts = group.iter().map(|o| ((), o.sats)).collect::<Vec<_>>();
            let budget = crate::memo::NoteBudget::for_payments(&amounts, 0)?;
            if plan.delivery == crate::memo::NoteSize::PaymentChange {
                ensure!(
                    group.len() == 1,
                    "payment with change requires one recipient"
                );
            }
            ensure!(
                group.windows(2).all(|p| p[0].to != p[1].to),
                "duplicate recipient"
            );
            if step == 0 {
                budget.change(deposit)?;
            }
        }
        for order in orders.iter().flatten() {
            ensure!(
                order.sats > 0 && plan.slot(&order.to)? != slot,
                "invalid payment order"
            );
            if let Some(a) = &order.attachment {
                ensure!(
                    plan.delivery == crate::memo::NoteSize::Attachment
                        && (1..=MAX_CONTENT_TYPE).contains(&a.content_type.len())
                        && a.payload.len() <= MAX_ATTACHMENT,
                    "invalid attachment"
                );
            }
        }
        Ok(Self {
            directory,
            slot,
            limits,
            orders,
            schedule,
            terms,
        })
    }

    pub fn deposit(&self) -> u64 {
        self.directory.invoices[self.slot].deposit_sats
    }

    pub fn deposit_kind(&self) -> crate::ledger::DepositKind {
        self.directory.plan.deposit
    }

    /// Resolve the same wallet-local instructions against the chosen
    /// funding agreement. Only this wallet receives its private targets.
    pub(crate) fn targets(&self, step: usize) -> Result<Vec<(Delivery<'_>, u64)>> {
        let book = &self.directory;
        let orders = self.orders.get(step).context("unknown payment window")?;
        orders
            .iter()
            .map(|order| {
                let invoice = &book.invoices[book.plan.slot(&order.to)?];
                Ok((
                    delivery(invoice, order.attachment.as_ref(), book.plan.delivery)?,
                    order.sats,
                ))
            })
            .collect()
    }

    pub fn active(&self, step: usize) -> Result<bool> {
        Ok(!self
            .orders
            .get(step)
            .context("unknown payment window")?
            .is_empty())
    }

    fn payment_inputs(
        &self,
        step: usize,
        live: usize,
        inbox: Inbox,
    ) -> Result<Option<Vec<InputNote>>> {
        let allowed = self
            .schedule
            .inputs(step, live, inbox.notes.len(), self.active(step)?)?;
        let Some(allowed) = allowed else {
            return Ok(None);
        };
        let budget = crate::memo::NoteBudget::for_payments(&self.targets(step)?, 0)?;
        Ok(Some(inbox.select(budget, allowed)?))
    }

    fn withdrawal_plan(
        &self,
        live: usize,
        principal: u64,
        inbox: &Inbox,
    ) -> Result<(Withdrawals, usize)> {
        let public = &self.directory.plan;
        let slots = self
            .terms
            .withdrawal_slots(live, public.windows.iter().copied())?;
        ensure!(
            inbox.notes.len().div_ceil(2) <= slots,
            "wallet needs more agreed payouts"
        );
        let plan = inbox.select_withdrawals(|classes| {
            public.minimum_groups.closing(
                live,
                public.wallets.len(),
                self.terms.exits,
                principal,
                classes.iter().copied(),
                self.limits.min_other_withdrawals,
            )
        })?;
        Ok((plan, slots))
    }

    /// Commit to the exact instructions before any deposit is signed. Recovery
    /// rejects changes even if a later payment hasn't been proved yet.
    pub fn remember(&self, seed: &Backup) -> Result<()> {
        seed.reopen()?.remember(
            "instructions",
            &encode(&(&self.directory, self.slot, self.limits, &self.orders))?,
            || Ok(()),
        )
    }
}

pub(crate) struct Payments {
    pub rows: Vec<Row>,
    pub contribution: Option<usize>,
    instructions: Instructions,
    ledger: Ledger,
    completed: usize,
    phase: Phase,
}

// Wallet-local only. The group learns neither the selected inputs nor
// the proposed withdrawal amounts during the readiness check.
enum Phase {
    Open,
    Ready(Option<Vec<InputNote>>),
    Submitted(Option<SpendBody>),
    Withdrawing {
        inbox: Inbox,
        plan: Withdrawals,
        slots: usize,
    },
    Closed(Closing),
}

/// An authenticated empty decision is distinct from a lost withdrawal record.
#[derive(Serialize, Deserialize)]
struct Closing {
    receipt: [u8; 32],
    proofs: Vec<Contribution>,
}

impl Closing {
    fn load(seed: &Backup, ledger: &Ledger) -> Result<Self> {
        seed.reopen()?.remember("close", &checkpoint(ledger)?, || {
            bail!("missing closing decision")
        })
    }

    fn spends(&self) -> Result<Vec<SpendBody>> {
        self.proofs.iter().map(Contribution::spend).collect()
    }

    fn check(&self, inbox: &Inbox, payouts: &[Payout]) -> Result<()> {
        ensure!(
            self.receipt == receipt(inbox, payouts)?,
            "withdrawal evidence changed"
        );
        let plan = inbox.restore_withdrawals(payouts)?;
        ensure!(self.proofs.len() == payouts.len(), "wrong withdrawal count");
        let mut keys = HashSet::new();
        for ((part, (_, paired)), payout) in self.proofs.iter().zip(plan.classes()).zip(payouts) {
            let spend = part.spend()?;
            ensure!(
                claim(&spend)? == *payout
                    && spend.second_nullifier.is_some() == paired
                    && keys.insert(payout.recipient),
                "wrong withdrawal status"
            );
        }
        Ok(())
    }
}

pub(crate) fn withdrawal_key(i: usize) -> String {
    format!("withdrawal-{i}")
}

impl Payments {
    pub fn begin(
        mut opening: Opening,
        network: bitcoin::Network,
        rows: Vec<Row>,
        instructions: Instructions,
        wallet: &Wallet,
        contribution: Option<usize>,
        seed: &Backup,
    ) -> Result<Self> {
        ensure!(
            rows.iter().all(|r| opening.coins.contains(&r.source)),
            "unconfirmed funding"
        );
        bind(instructions.terms, &mut opening.ledger, &rows)?;
        instructions
            .directory
            .plan
            .minimum_groups
            .opening(&opening.ledger)?;
        ensure!(
            opening
                .ledger
                .notes()
                .iter()
                .all(|n| n.deposit_kind() == Some(instructions.deposit_kind())),
            "different deposit recovery policy"
        );
        if let Some(index) = contribution {
            let source = &rows.get(index).context("missing contribution")?.source;
            let pos = opening
                .coins
                .iter()
                .position(|coin| coin == source)
                .context("missing funding coin")?;
            let note = wallet.one(&opening.ledger)?;
            ensure!(
                note.value == instructions.deposit()
                    && opening.ledger.notes()[pos].commitment
                        == commitment(note.value, ASSET, &wallet.owner(), &note.blinding)?,
                "deposit note does not match the funding coin"
            );
        } else {
            ensure!(
                instructions.deposit() == 0 && wallet.scan(&opening.ledger)?.notes.is_empty(),
                "unexpected deposit"
            );
        }
        let start = Funding {
            network,
            deposits: opening.coins.iter().map(|c| c.point.txid).collect(),
            terms: instructions.terms,
            limits: instructions.limits,
            rows: rows.clone(),
            widths: instructions.directory.plan.windows.clone(),
            minimum_groups: instructions.directory.plan.minimum_groups,
        };
        start.pin(seed)?;
        Ok(Self {
            rows,
            contribution,
            instructions,
            ledger: opening.ledger,
            completed: 0,
            phase: Phase::Open,
        })
    }

    fn live(&self) -> Result<usize> {
        self.ledger
            .notes()
            .len()
            .checked_sub(self.ledger.spent_count())
            .context("invalid note count")
    }

    // Do all cheap feasibility checks before any member starts a proof.
    pub fn plan_payment(&mut self, wallet: &Wallet, seed: &Backup, age: u32) -> Result<()> {
        ensure!(matches!(self.phase, Phase::Open), "unfinished payment");
        let step = self.completed;
        self.instructions
            .limits
            .admit(age, &Window::next(&self.ledger, step)?, seed)?;
        let inbox = wallet.scan(&self.ledger)?;
        let selected = self
            .instructions
            .payment_inputs(step, self.live()?, inbox)?;
        self.phase = Phase::Ready(selected);
        Ok(())
    }

    pub fn prove(&mut self, wallet: &Wallet, seed: &Backup, age: u32) -> Result<Vec<u8>> {
        let Phase::Ready(selected) = &self.phase else {
            bail!("payment not planned")
        };
        let step = self.completed;
        // Other wallets may have spent many blocks proving since planning.
        let replay = self
            .instructions
            .limits
            .admit(age, &Window::next(&self.ledger, step)?, seed)?
            .is_some();
        let Some(inputs) = selected else {
            self.phase = Phase::Submitted(None);
            // Postcard encodes None identically for both proof types. Every
            // relay still receives a fresh encrypted, fixed-width packet.
            return packet(&None::<()>, WALLET_PACKET);
        };
        let book = &self.instructions.directory;
        let orders = &self.instructions.orders[step];
        let to = self.instructions.targets(step)?;
        let request = encode(&(self.ledger.pool(), self.ledger.tree().root(), book, orders))?;
        let label = format!("payment-{step}");
        let record = seed.reopen()?;
        let (body, frame) = if book.plan.windows[step] == 1 {
            let proof = record.remember(&label, &request, || {
                ensure!(!replay, "missing saved payment");
                wallet.pay_from(&self.ledger, inputs.clone(), &to)?.encode()
            })?;
            let Envelope::SingleSpend { spend, .. } = Envelope::decode(&proof)? else {
                bail!("expected a single payment")
            };
            (spend, packet(&Some(proof), WALLET_PACKET)?)
        } else {
            let part = record.remember(&label, &request, || {
                ensure!(!replay, "missing saved payment");
                Contribution::new(wallet.prove_transfer_from(
                    &self.ledger,
                    inputs.clone(),
                    &to,
                    0,
                )?)
            })?;
            (part.spend()?, packet(&Some(part), WALLET_PACKET)?)
        };
        self.phase = Phase::Submitted(Some(body));
        Ok(frame)
    }

    pub fn apply(&mut self, env: &PaymentWindow, seed: &Backup, age: u32) -> Result<()> {
        let step = self.completed;
        let Phase::Submitted(pending) = &self.phase else {
            bail!("no prepared submission")
        };
        // Recheck the full schedule here independently of the coordinator.
        self.instructions.schedule.advance(
            step,
            self.live()?,
            crate::visibility::input_counts(env.spends()),
        )?;
        ensure!(
            env.spends()
                .flat_map(|s| &s.notes)
                .all(|n| n.memo.wire_len() == self.instructions.directory.plan.delivery.bytes()),
            "delivery size differs from plan"
        );
        if let Some(body) = pending {
            ensure!(env.spends().any(|s| s == body), "wallet payment missing");
        }
        let previous = Window::next(&self.ledger, step)?;
        let bytes = env.encode()?;
        let saved = self.instructions.limits.admit(age, &previous, seed)?;
        if let Some(exact) = &saved {
            ensure!(*exact == bytes, "payment history changed after restart");
        }
        // Validate both the proposed history and the recipient's private
        // exposure before committing either the ledger or its checkpoint.
        let mut proposed = self.ledger.clone();
        env.apply(&mut proposed, self.instructions.terms.settled())?;
        let balance = Wallet::from_backup(seed)?.scan(&proposed)?.balance()?;
        self.instructions.limits.amount(balance)?;
        // Every wallet pins its history, including windows where it was idle.
        // The prior pool commits to the funding rows and every earlier batch.
        // A restarted worker must see the identical envelope before advancing.
        if saved.is_none() {
            previous.retain(seed, bytes)?;
        }
        self.ledger = proposed;
        self.phase = Phase::Open;
        self.completed += 1;
        Ok(())
    }

    pub fn plan_close(&mut self, wallet: &Wallet) -> Result<()> {
        ensure!(
            self.completed == self.instructions.orders.len() && matches!(self.phase, Phase::Open),
            "unfinished payment"
        );
        let inbox = wallet.scan(&self.ledger)?;
        let (plan, slots) =
            self.instructions
                .withdrawal_plan(self.live()?, self.ledger.balance(), &inbox)?;
        self.phase = Phase::Withdrawing { inbox, plan, slots };
        Ok(())
    }

    pub fn close(
        &mut self,
        wallet: &Wallet,
        seed: &Backup,
        store: &Store,
    ) -> Result<Vec<crate::joint::Frame>> {
        let Phase::Withdrawing { inbox, plan, slots } = &self.phase else {
            bail!("withdrawals not planned")
        };
        let payouts = plan
            .amounts()
            .iter()
            .enumerate()
            .map(|(i, &sats)| {
                let key = Key::issue(store, &withdrawal_key(i), Purpose::Individual)?;
                Ok(Payout {
                    sats,
                    recipient: key.address(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let closed = seed
            .reopen()?
            .remember("close", &checkpoint(&self.ledger)?, || {
                let proofs = payouts
                    .iter()
                    .enumerate()
                    .map(|(i, p)| {
                        Contribution::new(plan.prove(wallet, &self.ledger, i, p.recipient)?)
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(Closing {
                    receipt: receipt(inbox, &payouts)?,
                    proofs,
                })
            })?;
        closed.check(inbox, &payouts)?;
        let frames = crate::joint::covered(&closed.proofs, *slots)?;
        self.phase = Phase::Closed(closed);
        Ok(frames)
    }

    pub fn approve(&self, opening: Opening, parts: &WitnessPlan) -> Result<Vec<Payout>> {
        let transcript = Transcript::read(parts)?;
        transcript.check_profile(self.instructions.directory.plan.proof)?;
        ensure!(
            self.completed == transcript.windows.len(),
            "payment history changed"
        );
        let Phase::Closed(closed) = &self.phase else {
            bail!("wallet is still open")
        };
        let mut ledger = opening.ledger;
        let payees = transcript.apply(self.instructions.terms, &mut ledger, &self.rows)?;
        crate::visibility::PublicGroups::measure(&ledger, &transcript)?
            .check(self.instructions.directory.plan.minimum_groups)?;
        // The pool digest commits to each exact, ordered payment envelope.
        // Closing claims consume notes but do not change that digest or tree.
        ensure!(
            ledger.pool() == self.ledger.pool()
                && ledger.tree().root() == self.ledger.tree().root(),
            "different payment history"
        );
        let withdrawals = transcript.withdrawals()?;
        let own = closed
            .spends()?
            .iter()
            .map(|spend| {
                ensure!(withdrawals.contains(&spend), "withdrawal changed");
                claim(spend)
            })
            .collect::<Result<Vec<_>>>()?;
        crate::visibility::require_other_withdrawals(
            &withdrawals,
            &own,
            self.instructions.limits.min_other_withdrawals,
        )?;
        Ok(payees)
    }
}

const ANCHOR: &[u8] = b"glyphteck/stock/pending/v3";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Funding {
    network: bitcoin::Network,
    // Consensus order determines the initial note positions. This order
    // can differ from the reserve roster, which is sorted by outpoint.
    deposits: Vec<bitcoin::Txid>,
    terms: Terms,
    limits: WalletLimits,
    rows: Vec<Row>,
    widths: Vec<usize>,
    minimum_groups: crate::visibility::MinimumGroupSizes,
}

impl Funding {
    fn load(seed: &Backup, network: bitcoin::Network) -> Result<Self> {
        let saved: Self = seed
            .reopen()?
            .recall("funding", ANCHOR)?
            .context("missing funding record")?;
        ensure!(saved.network == network, "wrong pending payment network");
        let t = saved.terms;
        Terms::new(t.funders, t.refunds, t.exits, t.layout)?;
        ensure!(
            saved.deposits.len() == t.funders,
            "missing deposit positions"
        );
        Ok(saved)
    }

    fn pin(&self, seed: &Backup) -> Result<()> {
        let stored = seed
            .reopen()?
            .remember("funding", ANCHOR, || Ok(self.clone()))?;
        ensure!(stored == *self, "changed funding or pending payment policy");
        Ok(())
    }
}

struct Window {
    slot: String,
    previous: Vec<u8>,
}

impl Window {
    fn next(ledger: &Ledger, step: usize) -> Result<Self> {
        Ok(Self {
            slot: format!("window-{step}"),
            previous: checkpoint(ledger)?,
        })
    }

    fn retain(&self, seed: &Backup, bytes: Vec<u8>) -> Result<()> {
        let stored = seed
            .reopen()?
            .remember(&self.slot, &self.previous, || Ok(bytes.clone()))?;
        ensure!(bytes == stored, "payment history changed after restart");
        Ok(())
    }

    fn saved(&self, seed: &Backup) -> Result<Option<Vec<u8>>> {
        seed.reopen()?.recall(&self.slot, &self.previous)
    }

    fn read(&self, seed: &Backup) -> Result<Vec<u8>> {
        self.saved(seed)?.context("missing payment window")
    }
}

/// A local checkpoint for a specified prefix. Never count this amount as
/// confirmed BTC. It may be impossible to collect if a funder disappears.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBalance {
    pub windows: usize,
    pub note_root: [u8; 32],
    pub pending_sats: u64,
}

/// Rebuild a wallet's view from its own accepted windows and the current
/// funding blocks. Verifies existing proofs. No sender, order files, or signer
/// is needed. The caller explicitly selects the checkpoint, never a silent
/// rollback to the last readable record.
pub fn recover_pending(seed: &Backup, blocks: &[String], through: usize) -> Result<PendingBalance> {
    let funding = Funding::load(seed, bitcoin::Network::Regtest)?;
    let terms = funding.terms;
    ensure!(
        blocks.len() == terms.ready() as usize,
        "expected the selected funded round"
    );
    let chain = Chain::from_blocks(Chain::decode(blocks)?, terms)?;
    restore_prefix(&funding, chain.deposits()?, seed, through)
}

/// A private snapshot of provisional receipts, anchored at the selected tip.
/// It cannot authorize a withdrawal or establish that anyone will sign.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReview {
    pub checked_at: crate::index::Checkpoint,
    pub fully_funded_at: u32,
    pub limits: WalletLimits,
    pub past_age_limit: bool,
    pub scheduled_windows: usize,
    pub selected_prefix: PendingBalance,
}

pub(crate) fn review_pending(
    node: &impl crate::joint::Policy,
    seed: &Backup,
    network: bitcoin::Network,
    index: &crate::index::Index,
    tip: crate::index::Checkpoint,
    through: usize,
) -> Result<PendingReview> {
    use crate::index::FundingProof;
    let funding = Funding::load(seed, network)?;
    let verified = index.verify(network, tip)?;
    let proof = FundingProof::new(funding.terms, index, &verified, funding.deposits.clone())?;
    let (opening, fully_funded_at) = proof.funded()?;
    let selected_prefix = restore_prefix(&funding, opening, seed, through)?;
    let coins = funding
        .rows
        .iter()
        .map(|r| r.source.clone())
        .collect::<Vec<_>>();
    node.require_funding(&proof, &coins)?;
    Ok(PendingReview {
        checked_at: tip,
        fully_funded_at,
        limits: funding.limits,
        past_age_limit: tip.height - fully_funded_at > funding.limits.max_age_blocks,
        scheduled_windows: funding.widths.len(),
        selected_prefix,
    })
}

// One restore follows a single append-only ledger from its verified opening.
// Keep only live values and markers for this pass. Spend paths and attachments
// are unnecessary when checking the exposure limit at each window.
struct PendingNotes {
    view: IncomingView,
    key: Zeroizing<Digest>,
    live: Vec<(Zeroizing<Digest>, Zeroizing<u64>)>,
}

impl PendingNotes {
    fn new(wallet: &Wallet) -> Self {
        Self {
            view: wallet.incoming_view(),
            key: Zeroizing::new(wallet.sk()),
            live: Vec::new(),
        }
    }

    fn check(&mut self, ledger: &Ledger, start: usize, limits: WalletLimits) -> Result<u64> {
        ensure!(
            ledger.notes().len() == ledger.tree().len() as usize,
            "inconsistent note positions"
        );
        let added = ledger.notes().get(start..).context("missing note prefix")?;
        let sats = self.advance(added, |nf| ledger.is_spent(nf))?;
        limits.amount(sats)?;
        Ok(sats)
    }

    fn advance(&mut self, added: &[RecordedNote], spent: impl Fn(&Digest) -> bool) -> Result<u64> {
        for note in added {
            if let Some(opening) = self.view.open(note) {
                let marker = nullifier(&note.commitment, &self.key);
                self.live
                    .push((Zeroizing::new(marker), Zeroizing::new(opening.value)));
            }
        }
        self.live.retain(|(marker, _)| !spent(marker));
        self.live.iter().try_fold(0u64, |sum, (_, value)| {
            sum.checked_add(**value).context("balance overflow")
        })
    }
}

fn restore_prefix(
    funding: &Funding,
    opening: Opening,
    seed: &Backup,
    through: usize,
) -> Result<PendingBalance> {
    let Opening { mut ledger, coins } = opening;
    ensure!(through <= funding.widths.len(), "unknown payment window");
    ensure!(
        coins
            .iter()
            .map(|c| c.point.txid)
            .eq(funding.deposits.iter().copied())
            && funding.rows.iter().all(|r| coins.contains(&r.source)),
        "deposit roster or funding order changed"
    );
    let terms = funding.terms;
    bind(terms, &mut ledger, &funding.rows)?;
    funding.minimum_groups.opening(&ledger)?;
    let mut notes = PendingNotes::new(&Wallet::from_backup(seed)?);
    let mut pending_sats = notes.check(&ledger, 0, funding.limits)?;
    for (step, &width) in funding.widths[..through].iter().enumerate() {
        let raw = Window::next(&ledger, step)?.read(seed)?;
        let window = PaymentWindow::decode(&raw)?;
        ensure!(window.len() == width, "unexpected payment window");
        funding.minimum_groups.window(&window)?;
        let start = ledger.notes().len();
        window.apply(&mut ledger, terms.settled())?;
        pending_sats = notes.check(&ledger, start, funding.limits)?;
    }
    Ok(PendingBalance {
        windows: through,
        note_root: ledger.tree().root(),
        pending_sats,
    })
}

fn checkpoint(ledger: &Ledger) -> Result<Vec<u8>> {
    encode(&(ledger.pool(), ledger.tree().root()))
}

// Bind restored notes, attachments and the public destination inside the
// encrypted decision. None of this private evidence goes to the driver.
fn receipt(inbox: &Inbox, payouts: &[Payout]) -> Result<[u8; 32]> {
    let notes = inbox
        .notes
        .iter()
        .map(|n| (n.value, n.blinding))
        .collect::<Vec<_>>();
    let files = inbox
        .data
        .iter()
        .map(|d| (d.blinding, &d.content_type, &d.payload))
        .collect::<Vec<_>>();
    Ok(hash_domain(
        b"wallet-close/v2",
        &[&encode(&(payouts, notes, files))?],
    ))
}

/// Recover the independent confirmed outputs of one wallet in its
/// private order, without sending an ownership list to the driver.
pub(crate) fn recover(
    chain: &Chain,
    wallet: &Wallet,
    seed: &Backup,
) -> Result<(usize, Vec<glyphteck_regtest::Coin>)> {
    let paid = chain.settled()?;
    let slots = crate::joint::withdrawal_slots(chain.terms, &paid.transcript.windows)?;
    let payouts = recovered_payouts(&paid.ledger, &paid.transcript, wallet, seed)?;
    let mut coins = vec![];
    for payout in payouts {
        let coin = chain
            .live
            .get(&payout.recipient)
            .context("withdrawal already spent")?;
        ensure!(
            paid.settlement.payouts.contains(coin) && coin.sats() == payout.sats,
            "wrong payout"
        );
        coins.push(coin.clone());
    }
    Ok((slots, coins))
}

#[cfg(test)]
#[path = "../tests/rounds/checkpoints.rs"]
mod checkpoint_tests;

#[cfg(test)]
#[path = "../tests/rounds/selection.rs"]
mod selection_tests;

pub(crate) fn recovered_payouts(
    ledger: &Ledger,
    transcript: &Transcript,
    wallet: &Wallet,
    seed: &Backup,
) -> Result<Vec<Payout>> {
    let closed = Closing::load(seed, ledger)?;
    let spends = closed.spends()?;
    let confirmed = transcript.withdrawals()?;
    let mut payouts = vec![];
    for spend in &spends {
        ensure!(confirmed.contains(&spend), "missing confirmed withdrawal");
        payouts.push(claim(spend)?);
    }
    let redeemed = wallet.redeemed(ledger, &spends)?;
    closed.check(&redeemed, &payouts)?;
    Ok(payouts)
}
