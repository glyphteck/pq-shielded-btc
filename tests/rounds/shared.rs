//! Same local instructions as the fully funded comparison. The common
//! withdrawal spends all deposits at once. The competing branch contains
//! only individual refunds, each at its own first allowed height.
use super::*;
use crate::{
    channel::tests::{Branches, only_payment, pair, party, rejected_early},
    joint::{self, Contribution},
    payments::{Directory, Instructions, Invoice},
    pqsb::{Key, Purpose, destination},
    trial::Sponsor,
};
use glyphteck_delivery::recovery::Store;
use glyphteck_regtest::{Engine, round};
use std::{collections::HashMap, path::Path};
use zeroize::Zeroizing;

const DELAY: u16 = 24;

const POLICY: Policy = Policy {
    confirmations: 1,
    claim_blocks: 3,
};

struct Holder {
    seed: Backup,
    wallet: Wallet,
    signer: Backup,
    refund: SecretKey,
    recovery: Refund,
    member: Member,
}

fn holder(store: &Store, slot: usize) -> Result<Holder> {
    let seed = store.record(&format!("seed-{slot}"), || {
        Ok(Zeroizing::new(Wallet::new().backup().to_vec()))
    })?;
    let wallet = Wallet::from_backup(&seed)?;
    let signer = store.record(&format!("sign-{slot}"), || {
        Ok(Zeroizing::new(pair().1.secret_bytes().to_vec()))
    })?;
    let secret = SecretKey::from_slice(&signer.reopen()?.recover()?)?;
    let refund = party(store, &format!("refund-{slot}"))?;
    let key = |prefix: &str| Key::issue(store, &format!("{prefix}-{slot}"), Purpose::Individual);
    let secp = Secp256k1::new();
    let member = Member {
        cosigner: PublicKey::from_secret_key(&secp, &secret),
        recipient: key("payout")?.address(),
    };
    let recovery = Refund {
        key: PublicKey::from_secret_key(&secp, &refund),
        recovery: key("recovery")?.address(),
    };
    Ok(Holder {
        seed,
        wallet,
        signer,
        refund,
        recovery,
        member,
    })
}

fn agreement(holders: &[Holder], layout: Shape) -> Result<Plan> {
    Plan::new(
        layout,
        holders.iter().map(|h| h.member).collect(),
        holders.iter().map(|h| h.recovery).collect(),
        DELAY,
        RootFee::Fixed,
    )
}

fn instructions(holders: &[Holder], path: &Path, spec: &crate::Plan) -> Result<Vec<Instructions>> {
    let invoices = holders
        .iter()
        .zip(&spec.wallets)
        .map(|(h, w)| Invoice::from_wallet(&h.wallet, w.deposit_sats))
        .collect();
    let directory = Directory {
        plan: spec.clone(),
        invoices,
    };
    holders
        .iter()
        .zip(&spec.wallets)
        .map(|(h, w)| {
            let orders = Instructions::load(directory.clone(), path, &h.wallet, w.deposit_sats)?;
            orders.remember(&h.seed)?;
            Ok(orders)
        })
        .collect()
}

// This experiment accepts exposure of every individual amount at the
// root, while requiring the local minimum specified in each order.
fn limits(order: &Instructions, count: usize) -> DisclosureLimits {
    DisclosureLimits {
        max_amounts: count,
        min_others: order.limits.min_other_withdrawals,
    }
}

fn settle(
    store: &Store,
    node: &RegtestNode,
    spec: &crate::Plan,
    holders: &[Holder],
    orders: &[Instructions],
    entries: Vec<(Lock, DepositBody)>,
    layout: Shape,
) -> Result<(Session, Session, Vec<Payout>)> {
    let entries_height = entries
        .iter()
        .map(|(l, _)| l.height)
        .max()
        .context("missing deposits")?;
    let mut other = entries.clone();
    other.reverse();
    let mut checker = agreement(holders, layout)?.open(node, POLICY, other)?;
    let mut book = agreement(holders, layout)?.open(node, POLICY, entries)?;
    ensure!(checker.ledger().pool() == book.ledger().pool());
    let leaves = holders
        .iter()
        .zip(orders)
        .map(|(h, order)| {
            let targets = order.targets(0)?;
            let identity = encode(&(book.ledger().pool(), book.ledger().tree().root()))?;
            let part: Contribution = h.seed.reopen()?.remember("payment", &identity, || {
                Contribution::new(h.wallet.prove_local_transfer(book.ledger(), &targets, 0)?)
            })?;
            part.unpack()
        })
        .collect::<Result<Vec<_>>>()?;
    let payments = PaymentWindow::new(vec![joint::remember(
        store,
        "transfers",
        spec.proof,
        leaves,
    )?])?;
    ensure!(payments.len() == spec.windows[0]);
    let wire = payments.encode()?;
    book.apply(node, &payments)?;
    checker.apply(node, &PaymentWindow::decode(&wire)?)?;
    let mut invoices = vec![];
    let mut leaves = vec![];
    let elapsed = node
        .height()?
        .checked_sub(entries_height)
        .context("funding changed")?;
    for (h, order) in holders.iter().zip(orders) {
        let payout = Payout {
            recipient: h.member.recipient,
            sats: h.wallet.scan(book.ledger())?.balance()?,
        };
        order.limits.amount(payout.sats)?;
        ensure!(
            elapsed <= order.limits.max_age_blocks,
            "pending payment interval ended"
        );
        let identity = encode(&(book.ledger().pool(), book.ledger().tree().root(), payout))?;
        let part: Contribution = h.seed.reopen()?.remember("withdrawal", &identity, || {
            Contribution::new(h.wallet.close(book.ledger(), payout)?)
        })?;
        invoices.push(payout);
        leaves.push(part.unpack()?);
    }
    let groups = joint::group_claims(leaves)?;
    let claims = groups
        .into_iter()
        .enumerate()
        .map(|(i, g)| joint::remember(store, &format!("claims-{i}"), spec.proof, g))
        .collect::<Result<Vec<_>>>()?;
    let encoded = claims
        .iter()
        .map(Envelope::encode)
        .collect::<Result<Vec<_>>>()?;
    println!(
        "private transfer bytes {}, withdrawal bytes {}",
        wire.len(),
        encoded.iter().map(Vec::len).sum::<usize>()
    );
    let copied = encoded
        .iter()
        .map(|bytes| Envelope::decode(bytes))
        .collect::<Result<Vec<_>>>()?;
    // Check the private transcript and the public transaction separately.
    let transcript = crate::clearing::Transcript {
        windows: vec![payments],
        claims,
    };
    crate::visibility::PublicGroups::measure(book.ledger(), &transcript)?
        .check(spec.minimum_groups)?;
    let intended = book.close(node, &transcript.claims)?;
    let repeated = checker.close(node, &copied)?;
    let all = transcript.withdrawals()?;
    for (invoice, order) in invoices.iter().zip(orders) {
        let requested = limits(order, invoices.len());
        let others = intended.review(*invoice, requested)?;
        ensure!(repeated.review(*invoice, requested)? == others);
        crate::visibility::require_other_withdrawals(
            &all,
            std::slice::from_ref(invoice),
            order.limits.min_other_withdrawals,
        )?;
    }
    Ok((intended, repeated, invoices))
}

fn exchange(
    node: &RegtestNode,
    first: &mut Session,
    second: &mut Session,
    holders: &[Holder],
    invoices: &[Payout],
    orders: &[Instructions],
) -> Result<()> {
    ensure!(holders.len() == invoices.len() && holders.len() == orders.len());
    // All groups complete their child before releasing root signatures.
    for (i, (h, &p)) in holders.iter().zip(invoices).enumerate() {
        let approval = first
            .approve(node, p, limits(&orders[i], holders.len()), &h.signer)?
            .context("missing child approval")?;
        ensure!(approval.branch != 0);
        first.receive(&approval)?;
        second.receive(&approval)?;
    }
    for (i, (h, &p)) in holders.iter().zip(invoices).enumerate() {
        let restart = || {
            second
                .approve(node, p, limits(&orders[i], holders.len()), &h.signer)?
                .context("missing root approval")
        };
        let approval = restart()?;
        ensure!(approval.branch == 0 && approval.signatures.len() == holders.len());
        ensure!(encode(&approval)? == encode(&restart()?)?);
        let mut invalid = approval.clone();
        invalid.signatures.swap(0, 1);
        ensure!(first.receive(&invalid).is_err());
        invalid.signatures.pop();
        ensure!(first.receive(&invalid).is_err());
        first.receive(&decode(&encode(&approval)?)?)?;
        ensure!(first.receive(&approval).is_err());
        // Withhold the final share from the second reader.
        if i + 1 < holders.len() {
            second.receive(&approval)?;
        }
    }
    ensure!(first.drafts[0].complete() && !second.drafts[0].complete());
    ensure!(
        second
            .retain(node, invoices[0], &holders[0].signer)
            .is_err()
    );
    Ok(())
}

fn deadline_case(
    node: &RegtestNode,
    lock: &Lock,
    refund: &Transaction,
    watch: &(RefundTicket, Vec<u8>),
) -> Result<()> {
    let deadline = lock.height + u32::from(DELAY);
    ensure!(watch.0.inspect(node, &watch.1)? == RefundStatus::Ready);
    ensure!(watch.0.relay(node, &watch.1)? == RefundStatus::InMempool);
    node.mine_empty(1)?;
    ensure!(node.height()? == deadline && only_payment(&node.block(deadline)?)? == refund);
    ensure!(
        watch.0.inspect(node, &watch.1)?
            == RefundStatus::Returned(OutputState::Available { confirmations: 1 })
    );
    ensure!(!node.unspent(&lock.coin)? && node.unspent(&Coin::at(refund, 0)?)?);
    Ok(())
}

fn generate(store: &Store, layout: Shape) -> Result<Branches> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rounds/eight");
    let spec = crate::Plan::read(&path)?;
    let count = spec.wallets.len();
    ensure!(spec.windows == [count] && spec.refunds.is_empty());
    let mut holders = (0..count)
        .map(|i| holder(store, i))
        .collect::<Result<Vec<_>>>()?;
    holders.sort_unstable_by_key(|h| h.wallet.owner());
    let orders = instructions(&holders, &path, &spec)?;
    let plan = agreement(&holders, layout)?;
    let budget = plan.budget();
    ensure!(
        orders
            .iter()
            .all(|order| budget.meets_limits(limits(order, count))),
        "split cannot guarantee the requested disclosure limits"
    );
    let sources = (0..count)
        .map(|i| Sponsor::saved(store, &format!("source-{i}")))
        .collect::<Result<Vec<_>>>()?;
    let addresses = sources.iter().map(Sponsor::address).collect::<Vec<_>>();
    let node = RegtestNode::matured(Engine::Stock, store, &addresses)?;
    let mut entries = vec![];
    let mut refunds = vec![];
    let mut watches = vec![];
    // Invoice delivery order is private. Schedule using independent
    // refund keys, with no reference to the order of payout programs.
    let mut schedule = (0..count).collect::<Vec<_>>();
    schedule.sort_unstable_by_key(|&i| holders[i].recovery.key.serialize());
    let mut outpoints = HashMap::new();
    for (i, (slot, source)) in schedule.into_iter().zip(sources).enumerate() {
        let h = &holders[slot];
        let order = &orders[slot];
        let sats = order.deposit();
        let coin = Coin::at(&node.block(u32::try_from(i + 1)?)?.txdata[0], 0)?;
        let output = plan.funding(h.member, h.recovery, sats)?;
        let change = Sponsor::saved(store, &format!("change-{i}"))?;
        let request = encode(&(&coin, &output, change.destination()))?;
        let (tx, fee): (Transaction, u64) =
            store.remember(&format!("lock-{i}"), &request, || {
                source.fund(&coin, &[output], change.destination())
            })?;
        let height = node.height()? + 1;
        let lock = Lock {
            height,
            coin: Coin::at(&tx, 1)?,
        };
        ensure!(
            plan.refund(&lock.coin, &holders[(slot + 1) % count].refund)
                .is_err()
        );
        let refund = plan.refund(&lock.coin, &h.refund)?;
        let watch = plan.retain_refund(&h.seed, &lock.coin, &refund)?;
        ensure!(watch.0.inspect(&node, &watch.1)? == RefundStatus::Unavailable);
        node.broadcast_and_mine(&tx, height, fee)?;
        ensure!(watch.0.relay(&node, &watch.1)? == RefundStatus::Waiting(u32::from(DELAY) - 1));
        rejected_early(&node, &refund)?;
        let credit: Vec<u8> = h.seed.reopen()?.remember("credit", &request, || {
            h.wallet.issue(sats, order.deposit_kind())?.encode()
        })?;
        let Envelope::Deposit(body) = Envelope::decode(&credit)? else {
            anyhow::bail!("expected a deposit")
        };
        entries.push((lock.clone(), body));
        if i == 0 {
            ensure!(
                agreement(&holders, layout)?
                    .open(&node, POLICY, entries.clone())
                    .is_err()
            );
            // No counterparty ever funds this branch. The lone depositor
            // recovers without even constructing the private ledger.
            let alone = RegtestNode::import(Engine::Stock, &node.blocks(height)?)?;
            alone.mine_empty(u32::from(DELAY) - 2)?;
            rejected_early(&alone, &refund)?;
            alone.mine_empty(1)?;
            deadline_case(&alone, &lock, &refund, &watch)?;
            alone.stop()?;
        }
        ensure!(outpoints.insert(h.recovery.key, lock.coin.point).is_none());
        watches.push(watch);
        refunds.push((lock, refund));
    }
    let at = node.height()?;
    let funding = node.blocks(at)?;
    let mut wrong = entries.clone();
    wrong[0].1.sats += 1;
    ensure!(
        agreement(&holders, layout)?
            .open(&node, POLICY, wrong)
            .is_err()
    );
    let mut duplicate = entries.clone();
    duplicate[0] = entries[1].clone();
    ensure!(
        agreement(&holders, layout)?
            .open(&node, POLICY, duplicate)
            .is_err()
    );
    node.check_rollback(at, |short| {
        ensure!(
            agreement(&holders, layout)?
                .open(short, POLICY, entries.clone())
                .is_err()
        );
        Ok(())
    })?;
    let (mut signed, mut stalled, invoices) =
        settle(store, &node, &spec, &holders, &orders, entries, layout)?;
    exchange(
        &node,
        &mut signed,
        &mut stalled,
        &holders,
        &invoices,
        &orders,
    )?;
    let mut sorted = (0..count).collect::<Vec<_>>();
    sorted.sort_unstable_by_key(|&i| holders[i].member.recipient);
    ensure!(count >= 4);
    let priority = sorted[0];
    let first = &holders[priority];
    // Follow the actual second group. Equal denominations need not be
    // adjacent in the signing roster.
    let second = &signed.drafts[2].group;
    ensure!(signed.drafts[1].group.contains(&0) && second.len() >= 2);
    let waiting = sorted[second[0]];
    let returning = sorted[second[1]];
    let watch = |i: usize| {
        let holder = &holders[i];
        Ticket::export(
            &node,
            outpoints[&holder.recovery.key],
            invoices[i],
            &holder.signer,
        )
    };
    let source = outpoints[&first.recovery.key];
    let invoice = invoices[priority];
    signed.before_broadcast(&node, source, invoice, &first.signer)?;
    signed.retain(&node, invoice, &first.signer)?;
    let (ticket, package) = Ticket::export(&node, source, invoice, &first.signer)?;
    let original = ticket.inspect(&node, &package)?;
    ensure!(original.pending.len() == 2 && original.pending[0].0.input.len() == count);
    // One root consumes all deposits. The first confirmed contribution
    // reaches its own relative deadline before every later one.
    let remaining_blocks = u32::from(DELAY) - u32::try_from(count)?;
    ensure!(original.blocks_before_refund == Some(remaining_blocks));
    for slot in [waiting, returning] {
        let holder = &holders[slot];
        signed.before_broadcast(
            &node,
            outpoints[&holder.recovery.key],
            invoices[slot],
            &holder.signer,
        )?;
    }
    ensure!(ticket.relay(&node, &package)?.in_mempool == 2);
    for (proof, bytes) in &watches {
        ensure!(
            proof.relay(&node, bytes)?
                == RefundStatus::Competing(original.pending[0].0.compute_txid())
        );
    }
    ensure!(ticket.relay(&node, &package)?.pending.is_empty());
    // No handoff to either of these members. One observes the actual
    // broadcast root before confirmation. The other returns after it.
    let (early, early_bytes) = watch(waiting)?;
    let open = early.inspect(&node, &early_bytes)?;
    ensure!(open.in_mempool == 1 && open.pending.len() == 1);
    ensure!(open.blocks_before_refund == Some(remaining_blocks));
    node.mine_empty(1)?;
    ensure!(ticket.inspect(&node, &package)?.unconfirmed() == 0);
    ensure!(watch(priority).is_err());
    let (late, late_bytes) = watch(returning)?;
    let branch = late.inspect(&node, &late_bytes)?;
    ensure!(branch.pending == open.pending && branch.blocks_before_refund.is_none());
    for ((_, refund), (proof, bytes)) in refunds.iter().zip(&watches) {
        ensure!(node.policy_rejection(refund)?.is_some());
        ensure!(
            proof.relay(&node, bytes)?
                == RefundStatus::OtherConfirmed(original.pending[0].0.compute_txid())
        );
    }
    node.check_rollback(at + 1, |short| {
        for (lock, _) in &refunds {
            ensure!(short.unspent(&lock.coin)?);
        }
        ensure!(ticket.relay(short, &package)?.in_mempool == 2);
        for (proof, bytes) in [(early, &early_bytes), (late, &late_bytes)] {
            let restored = proof.inspect(short, bytes)?;
            ensure!(restored.in_mempool == 1 && restored.pending == open.pending);
            ensure!(restored.blocks_before_refund == Some(remaining_blocks));
        }
        Ok(())
    })?;
    // Other members can still learn the root and collect after the original
    // funding deadline. The common spend removed the refund path.
    node.mine_empty(u32::from(DELAY))?;
    let mut remaining = 0;
    for (i, h) in holders.iter().enumerate() {
        let owner = outpoints[&h.recovery.key];
        let route = recover(&node, owner, invoices[i], &h.signer)?;
        remaining += route.pending.len();
        for (tx, fee) in route.pending {
            node.broadcast_and_mine(&tx, node.height()? + 1, fee)?;
        }
        ensure!(node.unspent(&route.payout)?);
    }
    ensure!(remaining == 1);
    let collected = node.blocks(node.height()?)?.split_off(at as usize);
    node.stop()?;
    let timeout = RegtestNode::import(Engine::Stock, &funding)?;
    // A fresh node with no mempool can relay the saved complete root.
    for (proof, bytes) in [(early, &early_bytes), (late, &late_bytes)] {
        let restored = proof.inspect(&timeout, bytes)?;
        ensure!(restored.pending.len() == 2 && restored.pending[0] == original.pending[0]);
    }
    let end = refunds[0].0.height + u32::from(DELAY);
    timeout.mine_empty(end - 2 - at)?;
    rejected_early(&timeout, &refunds[0].1)?;
    ensure!(ticket.inspect(&timeout, &package)?.unconfirmed() == 2);
    let last = count - 1;
    ensure!(
        stalled
            .approve(
                &timeout,
                invoices[last],
                limits(&orders[last], count),
                &holders[last].signer
            )
            .is_err()
    );
    timeout.mine_empty(1)?;
    ensure!(ticket.relay(&timeout, &package).is_err());
    for (i, (lock, refund)) in refunds.iter().enumerate() {
        if let Some((_, later)) = refunds.get(i + 1) {
            rejected_early(&timeout, later)?;
        }
        deadline_case(&timeout, lock, refund, &watches[i])?;
        ensure!(ticket.relay(&timeout, &package).is_err());
        ensure!(timeout.policy_rejection(&original.pending[0].0)?.is_some());
    }
    let expired = timeout.blocks(timeout.height()?)?.split_off(at as usize);
    timeout.stop()?;
    Ok(Branches {
        funding,
        collected,
        expired,
    })
}

// Replay observes locks, signed splits, visible recipients and the two
// competing histories only. The private ledgers never enter this file.
fn replay(branches: &Branches, layout: Shape) -> Result<()> {
    let at = u32::try_from(branches.funding.len())?;
    let paid = RegtestNode::import(Engine::Stock, &branches.funding)?;
    let mut splits = vec![];
    for raw in &branches.collected {
        paid.submit_block(raw)?;
        let block = paid.block(paid.height()?)?;
        splits.extend(block.txdata.into_iter().skip(1));
    }
    ensure!(splits.len() == 3);
    let root = &splits[0];
    let n = root.input.len();
    ensure!((4..=16).contains(&n) && root.output.len() == 2);
    let start = at
        .checked_sub(u32::try_from(n)?)
        .context("too few blocks")?;
    ensure!(start == bitcoin::blockdata::constants::COINBASE_MATURITY + u32::try_from(n)?);
    let mut funding = HashMap::new();
    let mut funding_fee = 0;
    let mut funding_bytes = 0;
    for i in 1..=n as u32 {
        let source = Coin::at(&paid.block(i)?.txdata[0], 0)?;
        let block = paid.block(start + i)?;
        let tx = only_payment(&block)?;
        ensure!(
            tx.input.len() == 1
                && tx.output.len() == 2
                && tx.input[0].previous_output == source.point
        );
        let mut template = tx.clone();
        let script = tx.input[0]
            .witness
            .last()
            .context("missing funding script")?;
        template.input[0].witness = Witness::from_slice(&[&[0; 73][..], script]);
        let fee = RATE * template.vsize() as u64;
        ensure!(
            tx.output
                .iter()
                .try_fold(source.sats(), |v, o| v.checked_sub(o.value.to_sat()))
                == Some(fee)
        );
        let coin = Coin::at(tx, 1)?;
        ensure!(funding.insert(coin.point, (start + i, coin)).is_none());
        funding_fee += fee;
        funding_bytes += tx.vsize();
    }
    let timeout = RegtestNode::import(Engine::Stock, &branches.funding)?;
    let mut refunds = HashMap::new();
    for raw in &branches.expired {
        timeout.submit_block(raw)?;
        let block = timeout.block(timeout.height()?)?;
        for tx in block.txdata.iter().skip(1) {
            ensure!(tx.input.len() == 1 && tx.output.len() == 1);
            let from = tx.input[0].previous_output;
            let (height, coin) = funding.get(&from).context("unknown deposit")?;
            ensure!(*height + u32::from(DELAY) == timeout.height()? && !timeout.unspent(coin)?);
            ensure!(refunds.insert(from, tx.clone()).is_none());
        }
    }
    ensure!(refunds.len() == n && timeout.height()? == at + u32::from(DELAY));
    let mut payouts = vec![];
    for (i, child) in splits[1..].iter().enumerate() {
        ensure!(
            child.input.len() == 1
                && child.input[0].previous_output == OutPoint::new(root.compute_txid(), i as u32)
        );
        for (vout, out) in child.output.iter().enumerate() {
            ensure!(paid.unspent(&Coin::at(child, vout)?)?);
            let sats = out.value.to_sat();
            check_collection(sats)?;
            payouts.push(Payout {
                recipient: destination(out)?,
                sats,
            });
        }
    }
    // The root always names cosigners in script order. On the matched
    // layout their child assignments are determined only at closing.
    payouts.sort_unstable_by_key(|p| p.recipient);
    ensure!(payouts.len() == n && payouts.windows(2).all(|p| p[0].recipient < p[1].recipient));
    let mut members = vec![];
    let mut funders = vec![];
    let mut locks = vec![];
    let mut ordered = vec![];
    for input in &root.input {
        let (height, coin) = funding
            .remove(&input.previous_output)
            .context("unmatched deposit")?;
        ensure!(!paid.unspent(&coin)? && input.witness.len() == n + 2);
        let script = bitcoin::Script::from_bytes(input.witness.last().context("unsigned input")?);
        let mut keys = vec![];
        for op in script.instructions_minimal() {
            if let bitcoin::script::Instruction::PushBytes(data) = op? {
                if data.len() == 33 {
                    keys.push(PublicKey::from_slice(data.as_bytes())?);
                }
            }
        }
        ensure!(keys.len() == n + 1);
        let refund = refunds.remove(&coin.point).context("wrong refund source")?;
        ensure!(timeout.unspent(&Coin::at(&refund, 0)?)?);
        if members.is_empty() {
            members.extend(payouts.iter().zip(&keys[..n]).map(|(p, &cosigner)| Member {
                cosigner,
                recipient: p.recipient,
            }));
        }
        // Every funding script commits to the whole signing roster.
        // Its final refund key is independent of any payout position.
        funders.push(Refund {
            key: keys[n],
            recovery: destination(&refund.output[0])?,
        });
        locks.push(Lock { height, coin });
        ordered.push(refund);
    }
    ensure!(
        funders
            .windows(2)
            .all(|p| p[0].key.serialize() < p[1].key.serialize())
    );
    let plan = Plan::new(layout, members, funders, DELAY, RootFee::Fixed)?;
    let mut refund_fee = 0;
    let mut locked = 0;
    for (i, (lock, refund)) in locks.iter().zip(&ordered).enumerate() {
        let coin = &lock.coin;
        let mut expected = plan.return_path(i)?.template(coin.point, coin.sats())?;
        let script = &plan.root.scripts[i];
        ensure!(refund.input[0].witness.len() == 3);
        expected.input[0].witness =
            Witness::from_slice(&[&refund.input[0].witness[0], &[], script.as_bytes()]);
        ensure!(expected == *refund);
        let principal = coin
            .sats()
            .checked_sub(plan.reserve(i))
            .context("fee exceeds lock")?;
        ensure!(plan.funding_output(i, principal)? == coin.output);
        refund_fee += coin.sats() - expected.output[0].value.to_sat();
        locked += coin.sats();
    }
    let budget = plan.budget();
    let terms = Funding {
        locks,
        refund_blocks: DELAY,
        policy: POLICY,
    };
    let mut session = Session::prepare(plan, terms, payouts)?;
    ensure!(session.drafts.len() == splits.len());
    for (draft, tx) in session.drafts.iter_mut().zip(&splits) {
        ensure!(tx.input.len() == draft.inputs.len());
        for ((input, (_, script)), signed) in
            draft.tx.input.iter_mut().zip(&draft.inputs).zip(&tx.input)
        {
            let is_root = tx.input.len() > 1;
            let count = draft.group.len();
            ensure!(signed.witness.len() == count + 1 + usize::from(is_root));
            let sigs = (0..count)
                .rev()
                .map(|i| signed.witness[i].to_vec())
                .collect::<Vec<_>>();
            for bytes in &sigs {
                ensure!(Signature::from_slice(bytes)?.sighash_type == EcdsaSighashType::All);
            }
            input.witness = witness(script, is_root, &sigs);
        }
        ensure!(draft.tx == *tx && draft.fee >= RATE * tx.vsize() as u64);
    }
    let limits = DisclosureLimits {
        max_amounts: budget.max_disclosed_amounts(),
        min_others: budget.guaranteed_other_payouts,
    };
    let tighter = DisclosureLimits {
        max_amounts: limits.max_amounts - 1,
        ..limits
    };
    let mut matching = Vec::new();
    for child in &splits[1..] {
        for payout in &child.output {
            let others = child
                .output
                .iter()
                .filter(|o| o.value == payout.value && o.script_pubkey != payout.script_pubkey)
                .count();
            let invoice = Payout {
                recipient: destination(payout)?,
                sats: payout.value.to_sat(),
            };
            ensure!(session.review(invoice, limits)? == others);
            ensure!(session.review(invoice, tighter).is_err());
            matching.push(others);
        }
    }
    matching.sort_unstable();
    println!(
        "{}",
        serde_json::json!({
            "shape":layout,"other_equal_payouts_in_same_tx":matching,
            "max_disclosed_amounts": limits.max_amounts,
            "contributors":n,"locked_sats":locked,"funding_sats":funding_fee,"funding_vbytes":funding_bytes,
            "signatures":budget.signatures,"all_split_sats":budget.all_fee_sats,
            "first_path_sats":budget.first[0].fee_sats,"first_payouts":budget.first[0].public_payouts(),
            "all_split_vbytes":splits.iter().map(Transaction::vsize).sum::<usize>(),
            "all_refunds_sats":refund_fee,"refund_vbytes":ordered.iter().map(Transaction::vsize).sum::<usize>()
        })
    );
    paid.stop()?;
    timeout.stop()
}

fn measure(layout: Shape, name: &str) -> Result<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(name);
    ensure!(!path.try_exists()?);
    Store::run("joint-split", &path, |store| {
        let branches = generate(store, layout)?;
        replay(&branches, layout)?;
        round::save(&path, &branches)
    })
}

#[test]
fn agreement_matches_cannot_substitute_for_published_matches() -> Result<()> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shared.json");
    let branches: Branches = round::read(&file)?;
    let blocks = crate::chain::Chain::decode(&branches.collected)?;
    let splits = blocks
        .iter()
        .flat_map(|b| b.txdata.iter().skip(1))
        .collect::<Vec<_>>();
    ensure!(splits.len() == 3);
    let payout = |out: &TxOut| -> Result<Payout> {
        Ok(Payout {
            recipient: destination(out)?,
            sats: out.value.to_sat(),
        })
    };
    let all = splits[1..]
        .iter()
        .flat_map(|tx| &tx.output)
        .map(payout)
        .collect::<Result<Vec<_>>>()?;
    let mut visible = Vec::new();
    for tx in &splits[1..] {
        for out in &tx.output {
            let p = payout(out)?;
            ensure!(all.iter().filter(|q| q.sats == p.sats).count() == 4);
            let actual = matching_payouts(&all, tx, p)?;
            let limits = DisclosureLimits {
                max_amounts: 4,
                min_others: 3,
            };
            assert!(limits.check(tx.output.len(), actual).is_err());
            visible.push(actual);
        }
    }
    visible.sort_unstable();
    assert_eq!(visible, [0, 0, 2, 2, 2, 2, 2, 2]);
    Ok(())
}

#[test]
#[ignore = "fresh stock payments, close only with equal amounts in every child"]
fn sign_equal_exits() -> Result<()> {
    measure(Shape::EqualGroups(2), "equal.json")
}

#[test]
#[ignore = "stock replay of complete and stalled funding histories"]
fn replay_shared_exits() -> Result<()> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/shared.json");
    replay(&round::read(&file)?, Shape::Groups(2))
}

#[test]
#[ignore = "stock replay of equal-amount groups and all refunds"]
fn replay_equal_exits() -> Result<()> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/equal.json");
    replay(&round::read(&file)?, Shape::EqualGroups(2))
}
