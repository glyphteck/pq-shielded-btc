//! The driver collects shuffled invoices, proofs and withdrawals. It sees the
//! invoice directory and public payouts. Note openings stay inside the wallets.
use crate::{
    Plan,
    agg::{LocalSpendProof, aggregate_tree},
    chain::{AGG_WIDTH, Chain, VERIFIER},
    clearing::{Transcript, claim},
    ledger::{Envelope, SpendBody, agg_verifier_id},
    participant::Agent,
    payments::{Directory, Invoice},
    pqsb::{Purpose, fee, verify_inputs},
    settlement::Row,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Sequence, Transaction, absolute::LockTime, transaction::Version};
use glyphteck_delivery::{local, mix::Mailbox, recovery::Store};
use glyphteck_regtest::{Coin, RegtestNode, relay, spending};
use serde::{Serialize, de::DeserializeOwned};
use std::{path::Path, time::Instant};

pub(crate) const INVOICE_PACKET: usize = 1_280;
pub(crate) const WALLET_PACKET: usize = 400_000;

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

pub(crate) fn unpack<T: DeserializeOwned>(bytes: Vec<u8>) -> Result<T> {
    let (n, rest) = bytes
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
    Ok(())
}

// Do expensive work before opening a timed relay batch. All users submit
// the same size and there is no corresponding message in the bitcoin graph.
pub(crate) fn submissions<T: DeserializeOwned>(agents: &[Agent]) -> Result<Vec<T>> {
    let inbox = Mailbox::start(agents.len(), WALLET_PACKET)?;
    for agent in agents {
        agent.submit_packet(inbox.address())?;
    }
    inbox.collect()?.into_iter().map(unpack).collect()
}

fn aggregate(store: &Store, agents: &[Agent], layer: usize) -> Result<Envelope> {
    let start = Instant::now();
    ensure!(agents.len() == AGG_WIDTH);
    let packets: Vec<(Vec<u8>, LocalSpendProof)> = submissions(agents)?;
    let mut leaves = packets
        .into_iter()
        .map(|(body, proof)| {
            let mut bytes = body.as_slice();
            let spend = SpendBody::decode(&mut bytes)?;
            ensure!(bytes.is_empty(), "trailing payment bytes");
            Ok((spend, proof))
        })
        .collect::<Result<Vec<_>>>()?;
    leaves.sort_unstable_by_key(|leaf| leaf.0.nullifier);
    let (spends, proofs): (Vec<_>, Vec<_>) = leaves.into_iter().unzip();
    println!(
        "layer {layer}   {} private payments prepared in {:.2?}",
        spends.len(),
        start.elapsed()
    );
    let bodies = spends
        .iter()
        .map(SpendBody::encode)
        .collect::<Result<Vec<_>>>()?;
    let proof = store.remember(
        &format!("aggregate-{layer}"),
        &local::encode(&bodies)?,
        || {
            let now = Instant::now();
            let bundle = aggregate_tree(&proofs)?;
            ensure!(
                bundle.verifier_bytes == VERIFIER,
                "unexpected aggregation verifier"
            );
            println!(
                "layer {layer}   aggregation in {:.2?}   {} proof bytes",
                now.elapsed(),
                bundle.proof_bytes.len()
            );
            Ok(bundle.proof_bytes)
        },
    )?;
    Ok(Envelope::AggBatch {
        verifier_id: agg_verifier_id(AGG_WIDTH, VERIFIER),
        spends,
        proof,
    })
}

/// Every payment is conditional on this exact settlement. One missing signature
/// can prevent it, so wallets never display the proposed outputs as bitcoin.
pub(crate) fn clear(
    store: &Store,
    node: &RegtestNode,
    chain: &Chain,
    mut funders: Vec<(Row, Agent)>,
    receivers: &[Agent],
    plan: &Plan,
) -> Result<()> {
    let terms = chain.terms;
    ensure!(
        chain.blocks.len() == terms.ready() as usize
            && funders.len() == terms.funders
            && receivers.len() + terms.funders == terms.exits
            && plan.terms()? == terms
    );
    funders.sort_unstable_by_key(|(row, _)| row.source.point);
    let (rows, payers): (Vec<_>, Vec<_>) = funders.into_iter().unzip();
    let wallets = payers.iter().chain(receivers).cloned().collect::<Vec<_>>();
    for wallet in &wallets {
        wallet.begin(chain, &rows)?;
    }
    let mut batches = Vec::new();
    for (step, senders) in plan.batches.iter().enumerate() {
        let mut active = Vec::new();
        for wallet in &wallets {
            if wallet.prove()? {
                active.push(wallet.clone());
            }
        }
        ensure!(active.len() == senders.len(), "incomplete payment batch");
        let env = if active.len() == 1 {
            let bytes = submissions::<Vec<u8>>(&active)?
                .pop()
                .context("missing payment proof")?;
            Envelope::decode(&bytes)?
        } else {
            aggregate(store, &active, step + 1)?
        };
        for wallet in &wallets {
            wallet.apply(&env)?;
        }
        batches.push(env);
    }
    let start = Instant::now();
    for wallet in &wallets {
        wallet.close()?;
    }
    let mut claims = submissions::<Vec<u8>>(&wallets)?
        .into_iter()
        .map(|bytes| {
            let env = Envelope::decode(&bytes)?;
            Ok((claim(&env)?.recipient, env))
        })
        .collect::<Result<Vec<_>>>()?;
    claims.sort_unstable_by_key(|(dest, _)| *dest);
    let claims = claims.into_iter().map(|(_, env)| env).collect();
    let transcript = Transcript { batches, claims };
    let mut ledger = chain.deposits()?.ledger;
    transcript.apply(terms, &mut ledger, &rows)?;
    let parts = transcript.pack(terms)?;
    let (bytes, proofs) = transcript.size()?;
    println!(
        "{} withdrawal proofs in {:.2?}   {bytes} envelope bytes   {proofs} proof bytes",
        wallets.len(),
        start.elapsed()
    );
    for wallet in &wallets {
        wallet.approve(parts.bytes())?;
    }
    println!("all wallets verified their payments and withdrawals, settlement pending");
    let mut pending = vec![];
    for (i, agent) in payers.iter().enumerate() {
        println!("signing publication for funder {}/{}", i + 1, terms.funders);
        let signed = agent.publish()?;
        ensure!(signed.len() == terms.parts);
        pending.extend(signed);
    }
    for (i, tx) in relay::deliver(pending)?.iter().enumerate() {
        node.broadcast_and_mine(tx, terms.ready() + 1 + i as u32, fee(&tx.output))?;
    }
    let published = Chain::read(node, terms)?;
    let proposal = published.proposed()?;
    ensure!(
        published.blocks.len() == terms.published() as usize
            && proposal.carriers.parts.bytes() == parts.bytes()
            && proposal.carriers.rows == rows
    );
    for agent in &payers {
        agent.accept(&published)?;
    }
    let coins = &proposal.carriers.coins;
    let outputs = proposal.outputs;
    let tx = relay::assembled(authorize(coins, &payers, outputs.clone())?)?;
    let cost = verify_inputs(coins, &tx, &outputs, Purpose::Joint)?;
    node.broadcast_and_mine(&tx, terms.settled(), cost)?;
    println!(
        "joint settlement confirmed   {} inputs   {} withdrawals   {} vB   {cost} miner sats",
        tx.input.len(),
        terms.exits,
        tx.vsize()
    );
    Ok(())
}

/// Joint signers independently prepare their own input and the exact same
/// outputs. No one releases any witness until every client is ready.
fn authorize(
    coins: &[Coin],
    agents: &[Agent],
    outputs: Vec<bitcoin::TxOut>,
) -> Result<Transaction> {
    ensure!(coins.len() == agents.len() && !coins.is_empty());

    let mut drafts = coins
        .iter()
        .map(|coin| {
            let mut tx = spending(coin.point, outputs.clone());
            // Relative sequence locks do not apply to version one transactions.
            tx.version = Version::ONE;
            tx
        })
        .collect::<Vec<_>>();
    let start = Instant::now();
    for round in 0..4096 {
        let at = LockTime::from_time(500_000_000 + round)?;
        let mut ready = 0;
        for ((draft, agent), coin) in drafts.iter_mut().zip(agents).zip(coins) {
            draft.lock_time = at;
            draft.input[0].sequence = Sequence::MAX;
            let Some(sequence) = agent.prepare(coin, draft)? else {
                break;
            };
            draft.input[0].sequence = Sequence(sequence);
            ready += 1;
        }
        println!(
            "joint draft {}   {ready}/{} ready   {:.1?}",
            round + 1,
            coins.len(),
            start.elapsed()
        );
        if ready != coins.len() {
            continue;
        }
        let mut tx = Transaction {
            version: Version::ONE,
            lock_time: at,
            input: Vec::new(),
            output: outputs,
        };
        for ((draft, agent), coin) in drafts.into_iter().zip(agents).zip(coins) {
            let mut signed = agent.distribute(coin, draft)?;
            tx.input
                .push(signed.input.pop().context("missing contribution")?);
        }
        return Ok(tx);
    }
    anyhow::bail!("no common draft prepared. no payout signatures released")
}
