//! The driver collects shuffled invoices, proofs and withdrawals. It sees the
//! invoice directory and public payouts. Note openings stay inside the wallets.
use crate::{
    Plan,
    agg::{LocalSpendProof, Root, aggregate_tree, encode_statement},
    chain::verifier,
    clearing::{PaymentWindow, Transcript, claim},
    exit::Distribution,
    index::{Checkpoint, FundingProof},
    ledger::{Envelope, MAX_BATCH_SPENDS, SpendBody, agg_verifier_id},
    participant::Agent,
    payments::{Directory, Invoice},
    pqsb::fee,
    settlement::{Row, distribution, read_publication},
    statement,
    visibility::{input_counts, withdrawal_classes},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    ScriptBuf, Sequence, Transaction,
    absolute::LockTime,
    consensus::{deserialize, serialize},
    transaction::Version,
};
use glyphteck_delivery::{local, mix::Mailbox, recovery::Store};
use glyphteck_regtest::{
    Coin, RegtestNode,
    mempool::{Connected, Limits},
    relay, spending,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{num::NonZeroU32, path::Path, time::Instant};

pub(crate) const INVOICE_PACKET: usize = 1_280;
pub(crate) const WALLET_PACKET: usize = 400_000;

// Set the width by the public stage. Neither the number of real messages
// nor the encoding length of an individual payload determines it.
pub(crate) trait Submission: Serialize + DeserializeOwned {
    const WIDTH: usize;
}

impl Submission for Vec<u8> {
    const WIDTH: usize = WALLET_PACKET;
}

impl Submission for Contribution {
    const WIDTH: usize = WALLET_PACKET;
}

/// One signed one-input sweep and the new output's witness script.
/// Bitcoin serialization keeps the signature and script lengths bounded.
#[derive(Serialize, serde::Deserialize)]
pub(crate) struct Collection {
    spend: Vec<u8>,
    script: Vec<u8>,
}

impl Submission for Collection {
    // At most 4,025 transaction bytes + 2,036 script bytes and framing.
    const WIDTH: usize = 6 * 1024;
}

impl Collection {
    pub(crate) fn new(tx: &Transaction, script: ScriptBuf) -> Self {
        Self {
            spend: serialize(tx),
            script: script.into_bytes(),
        }
    }

    pub(crate) fn read(self) -> Result<(Transaction, ScriptBuf)> {
        Ok((
            deserialize(&self.spend)?,
            ScriptBuf::from_bytes(self.script),
        ))
    }
}

pub(crate) type Frame = std::rc::Rc<[u8]>;

/// A single length-delimited object inside a fixed-width relay message.
pub(crate) fn packet<T: Serialize>(item: &T, width: usize) -> Result<Vec<u8>> {
    let bytes = local::encode(item)?;
    ensure!(bytes.len() + 4 <= width, "message exceeds relay frame");
    let mut frame = Vec::with_capacity(width);
    frame.extend(u32::try_from(bytes.len())?.to_le_bytes());
    frame.extend(bytes);
    frame.resize(width, 0);
    Ok(frame)
}

pub(crate) fn unpack<T: DeserializeOwned>(bytes: impl AsRef<[u8]>) -> Result<T> {
    let (n, rest) = bytes
        .as_ref()
        .split_first_chunk::<4>()
        .context("missing frame length")?;
    let (body, padding) = rest
        .split_at_checked(u32::from_le_bytes(*n) as usize)
        .context("short frame")?;
    ensure!(padding.iter().all(|&b| b == 0), "unexpected relay padding");
    local::decode(body)
}

/// Validate every wallet's instructions before funding or signing. The
/// coordinator obtains shuffled invoices, never the private orders.
pub(crate) fn register(plan: &Plan, path: &Path, agents: &[Agent]) -> Result<()> {
    ensure!(agents.len() == plan.wallets.len());
    let inbox = Mailbox::start(agents.len(), INVOICE_PACKET)?;
    for (agent, spec) in agents.iter().zip(&plan.wallets) {
        agent.register(inbox.address(), spec.deposit_sats)?;
    }
    let mut invoices = inbox
        .collect()?
        .into_iter()
        .map(unpack::<Invoice>)
        .collect::<Result<Vec<_>>>()?;
    invoices.sort_unstable_by(|a, b| {
        b.deposit_sats
            .cmp(&a.deposit_sats)
            .then(a.owner.cmp(&b.owner))
    });
    let directory = Directory {
        plan: plan.clone(),
        invoices,
    };
    for (agent, spec) in agents.iter().zip(&plan.wallets) {
        agent.load(&directory, path, spec.deposit_sats)?;
    }
    // Count independently shuffled bits before committing any funding. A
    // single per-wallet bitmap would reveal links across the windows.
    for (step, &width) in plan.windows.iter().enumerate() {
        let inbox = Mailbox::start(agents.len(), 1)?;
        for agent in agents {
            agent.count(step, inbox.address())?;
        }
        check_count(inbox.collect()?, width)?;
    }
    Ok(())
}

fn check_count(bits: Vec<Vec<u8>>, width: usize) -> Result<()> {
    ensure!(
        bits.iter().all(|b| matches!(b.as_slice(), [0] | [1])),
        "invalid enrollment"
    );
    ensure!(
        bits.iter().filter(|b| b[0] == 1).count() == width,
        "payment count differs from plan"
    );
    Ok(())
}

/// Return an equal number of messages for every participant, including
/// wallets with no payout. Finish padding before the timed relay opens.
/// Empty slots can share immutable plaintext locally. Each relay submission
/// still encrypts the entire frame independently.
pub(crate) fn covered<T: Submission>(values: &[T], slots: usize) -> Result<Vec<Frame>> {
    use rand::seq::SliceRandom;
    ensure!(slots > 0 && values.len() <= slots, "wrong withdrawal slots");
    let mut frames = values
        .iter()
        .map(|v| packet(&Some(v), T::WIDTH).map(Frame::from))
        .collect::<Result<Vec<_>>>()?;
    if frames.len() < slots {
        frames.resize(slots, packet(&None::<()>, T::WIDTH)?.into());
    }
    frames.shuffle(&mut rand::rng());
    Ok(frames)
}

pub(crate) fn take_frame(frames: &mut Vec<Frame>) -> Result<Frame> {
    frames.pop().context("no prepared packet")
}

// Do expensive work before opening a timed relay batch. All users submit
// the same size and there is no corresponding message in the bitcoin graph.
pub(crate) fn submissions<T: Submission>(agents: &[Agent], slots: usize) -> Result<Vec<Option<T>>> {
    ensure!(!agents.is_empty() && slots > 0, "missing submissions");
    // Fit as many equal-sized slots per wallet as one bounded mailbox
    // permits. Every pass covers the entire roster. Wallets randomize
    // which slots carry their real withdrawals before dispatch.
    let per_pass = (1..=slots)
        .rev()
        .find(|&n| glyphteck_delivery::mix::check_batch(agents.len() * n, T::WIDTH).is_ok())
        .context("roster exceeds relay limit")?;
    let mut frames = vec![];
    for start in (0..slots).step_by(per_pass) {
        let width = per_pass.min(slots - start);
        let inbox = Mailbox::start(agents.len() * width, T::WIDTH)?;
        for _ in 0..width {
            for agent in agents {
                agent.submit_packet(inbox.address())?;
            }
        }
        for frame in inbox.collect()? {
            frames.push(unpack(frame)?);
        }
    }
    Ok(frames)
}

pub(crate) fn withdrawal_slots(
    terms: crate::plan::Terms,
    windows: &[PaymentWindow],
) -> Result<usize> {
    // A one-input payment adds one live note. A two-input payment
    // preserves the count. No ownership or note opening is needed here.
    let additional = windows
        .iter()
        .flat_map(PaymentWindow::spends)
        .filter(|s| s.second_nullifier.is_none())
        .count();
    terms.withdrawal_slots(
        terms.funders + additional,
        windows.iter().map(PaymentWindow::len),
    )
}

pub(crate) fn real_submissions<T>(frames: Vec<Option<T>>, width: usize) -> Result<Vec<T>> {
    let payments: Vec<_> = frames.into_iter().flatten().collect();
    ensure!(payments.len() == width, "wrong number of real payments");
    Ok(payments)
}

/// The same sealed relay payload carries a private payment or a terminal
/// withdrawal. The only unencrypted object retained by the chain is a body
/// and its group's proof. Note openings never travel to the aggregator.
#[derive(Serialize, serde::Deserialize)]
pub(crate) struct Contribution {
    body: Vec<u8>,
    proof: LocalSpendProof,
}

pub(crate) type Leaf = (SpendBody, LocalSpendProof);

impl Contribution {
    pub fn new((body, proof): Leaf) -> Result<Self> {
        ensure!(body.shape()? == proof.shape, "wrong proof shape");
        Ok(Self {
            body: body.encode()?,
            proof,
        })
    }

    pub fn spend(&self) -> Result<SpendBody> {
        let mut bytes = self.body.as_slice();
        let body = SpendBody::decode(&mut bytes)?;
        ensure!(
            bytes.is_empty() && body.shape()? == self.proof.shape,
            "invalid contribution"
        );
        Ok(body)
    }

    pub(crate) fn unpack(self) -> Result<Leaf> {
        Ok((self.spend()?, self.proof))
    }
}

fn collect(agents: &[Agent], count: usize, slots: usize) -> Result<Vec<Leaf>> {
    real_submissions(submissions::<Contribution>(agents, slots)?, count)?
        .into_iter()
        .map(Contribution::unpack)
        .collect()
}

pub(crate) fn group_claims(claims: Vec<Leaf>) -> Result<Vec<Vec<Leaf>>> {
    let mut groups = std::collections::BTreeMap::new();
    for (body, proof) in claims {
        let recipient = claim(&body)?.recipient;
        let shape = body.shape()?;
        ensure!(
            groups.insert((shape, recipient), (body, proof)).is_none(),
            "duplicate withdrawal"
        );
    }
    let mut result: Vec<Vec<Leaf>> = Vec::new();
    for ((shape, _), leaf) in groups {
        if result
            .last()
            .is_none_or(|v| v.len() == MAX_BATCH_SPENDS || v[0].1.shape != shape)
        {
            result.push(Vec::new());
        }
        result.last_mut().unwrap().push(leaf);
    }
    Ok(result)
}

pub(crate) fn aggregate(root: Root, mut leaves: Vec<Leaf>) -> Result<Envelope> {
    let width = statement::width(leaves.len())?;
    let shape = leaves[0].0.shape()?;
    if shape.is_payment() {
        leaves.sort_unstable_by_key(|leaf| leaf.0.nullifier);
    }
    let pin = verifier(root, shape, leaves.len())?;
    let (spends, proofs): (Vec<_>, Vec<_>) = leaves.into_iter().unzip();
    let bundle = aggregate_tree(root, &proofs)?;
    ensure!(
        bundle.verifier_bytes == pin,
        "unexpected aggregation verifier"
    );
    Ok(Envelope::AggBatch {
        verifier_id: agg_verifier_id(root, shape, width, pin),
        spends,
        proof: root.encode(bundle.proof_bytes)?,
    })
}

pub(crate) fn remember(
    store: &Store,
    label: &str,
    root: Root,
    mut leaves: Vec<Leaf>,
) -> Result<Envelope> {
    // Stable across a fresh relay shuffle. The inputs commit to the live
    // anchor, pool history and body, independently of local proof randomness.
    let first = leaves.first().context("empty proof group")?;
    let shape = first.0.shape()?;
    if shape.is_payment() {
        leaves.sort_unstable_by_key(|(s, _)| s.nullifier);
    }
    let pin = verifier(root, shape, leaves.len())?;
    let binding = leaves
        .iter()
        .map(|(s, p)| Ok((s.encode()?, encode_statement(&p.public_inputs))))
        .collect::<Result<Vec<_>>>()?;
    let request = local::encode(&(pin, binding))?;
    let start = Instant::now();
    let bytes = store.remember(label, &request, || aggregate(root, leaves)?.encode())?;
    println!(
        "{label}   {:.2?}   {} envelope bytes",
        start.elapsed(),
        bytes.len()
    );
    Envelope::decode(&bytes)
}

/// One proof for each actual input count. A one-leaf group within a
/// mixed window uses the same duplicate-last rule as any other odd group.
fn payment_window(
    store: &Store,
    step: usize,
    root: Root,
    leaves: Vec<Leaf>,
) -> Result<PaymentWindow> {
    let mut grouped = std::collections::BTreeMap::<_, Vec<Leaf>>::new();
    for leaf in leaves {
        let shape = leaf.0.shape()?;
        ensure!(shape.is_payment(), "expected a payment");
        grouped.entry(shape).or_default().push(leaf);
    }
    let groups = grouped
        .into_iter()
        .map(|(shape, members)| {
            let inputs = shape.dimensions().0;
            remember(store, &format!("payments-{step}-{inputs}"), root, members)
        })
        .collect::<Result<_>>()?;
    PaymentWindow::new(groups)
}

/// Every payment is conditional on this exact settlement. One missing signature
/// can prevent it, so wallets never display the proposed outputs as bitcoin.
pub(crate) fn clear(
    store: &Store,
    node: &impl Policy,
    funding: &FundingProof,
    mut funders: Vec<(Row, Agent)>,
    wallets: &[Agent],
    plan: &Plan,
    max_new_drafts: NonZeroU32,
) -> Result<usize> {
    let (terms, schedule) = plan.schedule()?;
    ensure!(
        funders.len() == terms.funders
            && wallets.len() == plan.wallets.len()
            && funding.terms == terms
    );
    let opening = funding.opening()?;
    let available = || node.require_funding(funding, &opening.coins);
    available()?;
    funders.sort_unstable_by_key(|(row, _)| row.source.point);
    let (rows, payers): (Vec<_>, Vec<_>) = funders.into_iter().unzip();
    for wallet in wallets {
        wallet.begin(funding, &rows)?;
    }
    let mut windows = Vec::new();
    let mut live = terms.funders;
    for (step, &width) in plan.windows.iter().enumerate() {
        Agent::prove(store, wallets)?;
        let window = if width == 1 {
            let bytes = real_submissions(submissions::<Vec<u8>>(wallets, 1)?, width)?
                .pop()
                .context("missing payment proof")?;
            let window = PaymentWindow::new(vec![Envelope::decode(&bytes)?])?;
            live = schedule.advance(step, live, input_counts(window.spends()))?;
            window
        } else {
            // Reject an impossible combination before the first recursive
            // proof. No wallet reveals its choice outside the usual shuffle.
            let leaves = collect(wallets, width, 1)?;
            live = schedule.advance(step, live, input_counts(leaves.iter().map(|p| &p.0)))?;
            payment_window(store, step, plan.proof, leaves)?
        };
        // A prover can be away for many blocks. Check before a wallet
        // accepts this window or forwards any of its receipts.
        available()?;
        for wallet in wallets {
            wallet.apply(&window)?;
        }
        windows.push(window);
    }
    let start = Instant::now();
    Agent::close(store, wallets)?;
    let slots = terms.withdrawal_slots(live, plan.windows.iter().copied())?;
    let leaves = collect(wallets, terms.exits, slots)?;
    let classes = withdrawal_classes(leaves.iter().map(|p| &p.0))?;
    plan.minimum_groups.closing(
        live,
        wallets.len(),
        terms.exits,
        opening.ledger.balance(),
        classes.into_iter(),
        0,
    )?;
    let claims = group_claims(leaves)?
        .into_iter()
        .enumerate()
        .map(|(i, group)| remember(store, &format!("withdrawals-{i}"), plan.proof, group))
        .collect::<Result<Vec<_>>>()?;
    let transcript = Transcript { windows, claims };
    let mut ledger = opening.ledger;
    let payees = transcript.apply(terms, &mut ledger, &rows)?;
    let parts = transcript.pack(terms)?;
    let (bytes, proofs) = transcript.size()?;
    println!(
        "{} withdrawals   {} withdrawal proofs   {:.2?}   {bytes} envelope bytes   {proofs} proof bytes",
        terms.exits,
        transcript.claims.len(),
        start.elapsed()
    );
    for wallet in wallets {
        wallet.approve(parts.bytes())?;
    }
    println!("all wallets verified their payments and withdrawals, settlement pending");
    available()?;
    let mut pending = vec![];
    for (i, agent) in payers.iter().enumerate() {
        println!("signing publication for funder {}/{}", i + 1, terms.funders);
        pending.push(agent.publish()?);
    }
    // These parents have no public effect yet. Each commits to the exact
    // reserve and every reveal script. Check them with the funded node.
    let mut publication = relay::deliver(pending)?;
    publication.extend(parts.reveals(&publication)?);
    let candidate = read_publication(terms, &opening.coins, &publication)?;
    ensure!(candidate.parts.bytes() == parts.bytes() && candidate.rows == rows);
    let outputs = distribution(&parts, &candidate.coins, &payees)?;
    let parents = &publication[..terms.funders];
    for parent in parents {
        node.check(&[(parent, fee(&parent.output))])?;
    }
    for wallet in wallets {
        wallet.review(&publication)?;
    }
    let plan = Distribution {
        coins: candidate.coins,
        publication,
        outputs,
    };
    let coins = &plan.coins;
    ensure!(coins.len() == payers.len());
    let drafts = prepare(
        store,
        coins,
        &plan.outputs,
        max_new_drafts,
        |i, coin, draft| {
            if i == 0 {
                available()?;
            }
            payers[i].prepare(coin, draft)
        },
    )?;
    available()?;
    let tx = authorize(&plan, funding.network, &payers, drafts, available)?;
    // Retain the exact signed package before consulting a fallible node.
    // A temporary policy or connection failure must not erase the holder's
    // only route to recovery. Nothing leaves for relay until preflight passes.
    let holder = handoff(wallets.len(), |i| wallets[i].retain_settlement(&tx))?;
    let view = funding.index.verify(funding.network, funding.checkpoint)?;
    preflight(node, &view, &plan.publication, &tx)?;
    available()?;
    Ok(holder)
}

pub(crate) trait Policy {
    fn chain_tip(&self) -> Result<Checkpoint>;
    /// Confirmed view only. Inspect pending spends independently so an
    /// already relayed parent does not make its descendants unrecoverable.
    fn confirmed_unspent(&self, coin: &Coin, tip: Checkpoint) -> Result<bool>;
    fn limits(&self) -> Result<Limits>;
    fn connected(&self, parents: &[bitcoin::Txid]) -> Result<Connected>;

    /// A new collection or direct return must have both a confirmed coin
    /// and no pending spender in the same local observation.
    fn require_unspent(&self, coin: &Coin, tip: Checkpoint) -> Result<()> {
        self.with_pending(tip, &[coin.point], |pending| {
            ensure!(
                pending.spender(coin.point).is_none() && self.confirmed_unspent(coin, tip)?,
                "output is spent or unavailable"
            );
            Ok(())
        })
    }

    /// Check all original deposits against the same branch. No wallet
    /// should act on a new pending payment after any deposit is in flight.
    fn require_funding(&self, funding: &FundingProof, sources: &[Coin]) -> Result<()> {
        ensure!(sources.len() == funding.terms.funders, "incomplete funding");
        let points = sources.iter().map(|c| c.point).collect::<Vec<_>>();
        let tip = self.chain_tip()?;
        self.with_pending(tip, &points, |snapshot| {
            self.check_tip(funding)?;
            ensure!(
                snapshot.transactions().next().is_none(),
                "funding spend in mempool"
            );
            for coin in sources {
                ensure!(
                    self.confirmed_unspent(coin, tip)?,
                    "funding unavailable or spent"
                );
            }
            Ok(())
        })
    }

    fn with_pending<T>(
        &self,
        tip: Checkpoint,
        points: &[bitcoin::OutPoint],
        check: impl FnOnce(&glyphteck_regtest::mempool::Spends) -> Result<T>,
    ) -> Result<T> {
        // A missing output has no bestblock of its own. Bracket even
        // negative responses with the same chain and mempool checks.
        ensure!(
            self.chain_tip()? == tip,
            "index is on a different chain tip"
        );
        let snapshot = self.pending(points)?;
        let result = check(&snapshot)?;
        ensure!(
            self.pending(points)? == snapshot,
            "mempool changed during check"
        );
        ensure!(self.chain_tip()? == tip, "chain tip changed during check");
        Ok(result)
    }

    fn pending(&self, points: &[bitcoin::OutPoint]) -> Result<glyphteck_regtest::mempool::Spends>;
    fn check(&self, txs: &[(&Transaction, u64)]) -> Result<()>;
    fn check_tip(&self, funding: &FundingProof) -> Result<()>;
}

impl Policy for RegtestNode {
    fn chain_tip(&self) -> Result<Checkpoint> {
        let (height, hash) = self.tip()?;
        Ok(Checkpoint { height, hash })
    }
    fn limits(&self) -> Result<Limits> {
        self.cluster_limits()
    }
    fn connected(&self, parents: &[bitcoin::Txid]) -> Result<Connected> {
        RegtestNode::connected(self, parents)
    }

    fn confirmed_unspent(&self, coin: &Coin, tip: Checkpoint) -> Result<bool> {
        self.unspent_at(coin, tip.hash)
    }
    fn pending(&self, points: &[bitcoin::OutPoint]) -> Result<glyphteck_regtest::mempool::Spends> {
        self.pending_spends(points)
    }
    fn check(&self, txs: &[(&Transaction, u64)]) -> Result<()> {
        self.check_package(txs)
    }
    fn check_tip(&self, funding: &FundingProof) -> Result<()> {
        ensure!(
            funding.network == bitcoin::Network::Regtest && self.chain_tip()? == funding.checkpoint,
            "funding branch changed"
        );
        Ok(())
    }
}

mod schedule;
#[cfg(test)]
pub(crate) use schedule::RelayPlan;
pub use schedule::{Coverage, PackageStatus, PayoutLocation};
pub(crate) use schedule::{preflight, status};

/// Delivery is independent after signing. A missing copy must not prevent
/// another wallet from relaying its own. The plan orders non-funders last.
fn handoff(count: usize, mut retain: impl FnMut(usize) -> Result<()>) -> Result<usize> {
    let mut holder = None;
    let mut copies = 0;
    for i in 0..count {
        match retain(i) {
            Ok(()) => {
                holder = Some(i);
                copies += 1;
            }
            Err(error) => eprintln!("wallet could not retain settlement: {error}"),
        }
    }
    println!("{copies}/{count} wallets retained the signed settlement, still pending");
    holder.context("no wallet retained the signed settlement")
}

const MAX_ATTEMPTS: u32 = 4096;
const FIRST_TIME: u32 = 500_000_000;

/// The public attempt number is one-based. It can select a lock time,
/// never a funding input, payout, script, sequence or signing key.
pub(crate) fn draft_time(number: u32) -> Result<LockTime> {
    ensure!((1..=MAX_ATTEMPTS).contains(&number), "invalid draft number");
    Ok(LockTime::from_time(FIRST_TIME + (number - 1))?)
}

pub(crate) fn draft_number(at: LockTime) -> Result<u32> {
    let number = at
        .to_consensus_u32()
        .checked_sub(FIRST_TIME - 1)
        .context("invalid draft time")?;
    ensure!(draft_time(number)? == at, "invalid draft time");
    Ok(number)
}

pub(crate) fn proposal(coin: &Coin, outputs: &[bitcoin::TxOut], at: LockTime) -> Transaction {
    let mut tx = spending(coin.point, outputs.to_vec());
    // Relative sequence locks do not apply to version one transactions.
    tx.version = Version::ONE;
    tx.lock_time = at;
    tx.input[0].sequence = Sequence::MAX;
    tx
}

/// Joint signers independently prepare their own input and the exact same
/// outputs. No one releases any witness until every client is ready.
/// The caller limits new work for this invocation. The limit changes no
/// transaction, agreement or wallet decision and is safe to change on resume.
pub(crate) fn prepare(
    store: &Store,
    coins: &[Coin],
    outputs: &[bitcoin::TxOut],
    max_new_drafts: NonZeroU32,
    mut attempt: impl FnMut(usize, &Coin, &Transaction) -> Result<Option<u32>>,
) -> Result<Vec<Transaction>> {
    ensure!(!coins.is_empty());
    let mut drafts = coins
        .iter()
        .map(|coin| proposal(coin, outputs, LockTime::ZERO))
        .collect::<Vec<_>>();
    let start = Instant::now();
    // A saved rejection avoids waking every wallet after a restart.
    // A saved success never authorizes anything. Reopen that exact draft
    // in each participant's own journal before asking for a signature.
    let agreement = crate::ledger::hash_domain(
        b"settlement-preparation/v1",
        &[&local::encode(&(coins, outputs))?],
    );
    let mut fresh = 0;
    for round in 0..MAX_ATTEMPTS {
        let number = round + 1;
        let at = draft_time(number)?;
        let mut probe = || -> Result<Vec<u32>> {
            let mut sequences = Vec::with_capacity(coins.len());
            for (index, (draft, coin)) in drafts.iter_mut().zip(coins).enumerate() {
                draft.lock_time = at;
                draft.input[0].sequence = Sequence::MAX;
                let Some(sequence) = attempt(index, coin, draft)? else {
                    break;
                };
                draft.input[0].sequence = Sequence(sequence);
                sequences.push(sequence);
            }
            Ok(sequences)
        };
        let mut progress = None;
        let saved = store.remember(&format!("joint-draft-{round}"), &agreement, || {
            // This also runs inside the refund wallet. Its stdout is the
            // framed reply channel, so diagnostics must stay on stderr.
            fresh += 1;
            eprintln!("preparing draft {number}   {fresh}/{max_new_drafts} this run");
            let started = Instant::now();
            let ready = probe()?;
            progress = Some((ready.len(), started.elapsed()));
            Ok((ready.len() == coins.len()).then_some(ready))
        })?;
        // Only report a checkpoint after the encrypted record is durable.
        if let Some((count, elapsed)) = progress {
            eprintln!(
                "saved draft {number}   {count}/{} ready   {elapsed:.1?}   {:.1?} this run",
                coins.len(),
                start.elapsed()
            );
        }
        if let Some(expected) = saved {
            ensure!(
                expected.len() == coins.len(),
                "incomplete preparation record"
            );
            if progress.is_none() {
                ensure!(probe()? == expected, "saved draft no longer ready");
            }
            return Ok(drafts);
        }
        if fresh == max_new_drafts.get() && number < MAX_ATTEMPTS {
            anyhow::bail!(
                "paused after draft {number}. no payout signatures released. resume the same session at draft {}",
                number + 1
            );
        }
    }
    anyhow::bail!("no common draft prepared. no payout signatures released")
}

fn authorize(
    plan: &Distribution,
    network: bitcoin::Network,
    agents: &[Agent],
    drafts: Vec<Transaction>,
    available: impl Fn() -> Result<()>,
) -> Result<Transaction> {
    let coins = &plan.coins;
    ensure!(drafts.len() == coins.len() && agents.len() == coins.len());
    let at = drafts.first().context("no prepared draft")?.lock_time;
    ensure!(
        drafts
            .iter()
            .zip(coins)
            .all(|(tx, coin)| tx.version == Version::ONE
                && tx.lock_time == at
                && tx.output == plan.outputs
                && tx.input.len() == 1
                && tx.input[0].previous_output == coin.point),
        "drafts disagree with confirmed reserves or payouts"
    );
    let agreement = plan.agreement(network, at)?;
    let shares = sign_together(
        agents.len(),
        agreement,
        |i| agents[i].stage(&coins[i], &drafts[i]),
        |i| {
            available()?;
            agents[i].authorize(agreement)
        },
        |i| agents[i].contribution(network),
    )?;
    plan.assemble(network, at, shares)
}

/// First persist every draft. Then sign locally. Only after every
/// signature is recoverable may the driver collect any of them. A
/// participant can still withhold a signature or lose its live record.
fn sign_together<T>(
    count: usize,
    agreement: [u8; 32],
    mut stage: impl FnMut(usize) -> Result<[u8; 32]>,
    mut sign: impl FnMut(usize) -> Result<()>,
    release: impl FnMut(usize) -> Result<T>,
) -> Result<Vec<T>> {
    ensure!(count > 0, "no signers");
    for i in 0..count {
        ensure!(stage(i)? == agreement, "inconsistent prepared settlement");
    }
    for i in 0..count {
        sign(i)?;
    }
    (0..count).map(release).collect()
}

#[cfg(test)]
#[path = "../tests/rounds/submissions.rs"]
mod tests;
