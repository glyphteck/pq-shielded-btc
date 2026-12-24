//! The driver collects shuffled invoices, proofs and withdrawals. It sees the
//! invoice directory and public payouts. Note openings stay inside the wallets.
use crate::{
    agg::{LocalSpendProof, aggregate_tree},
    chain::{Chain, PUBLISHED, READY, SETTLED, VERIFIER},
    clearing::{Transcript, claim},
    ledger::{Envelope, SpendBody, agg_verifier_id},
    participant::Agent,
    payments::{Directory, Invoice},
    pqsb::{fee, verify_inputs},
    settlement::{EXITS, PARTICIPANTS, PARTS, Row},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Sequence, Transaction, absolute::LockTime, transaction::Version};
use glyphteck_delivery::{local, mix::Mailbox, recovery::Store};
use glyphteck_regtest::{Coin, RegtestNode, relay, spending};
use serde::{Serialize, de::DeserializeOwned};
use std::time::Instant;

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

fn unpack<T: DeserializeOwned>(bytes: Vec<u8>) -> Result<T> {
    let (n, rest) = bytes
        .split_first_chunk::<4>()
        .context("missing frame length")?;
    let (body, padding) = rest
        .split_at_checked(u32::from_le_bytes(*n) as usize)
        .context("short frame")?;
    ensure!(padding.iter().all(|&b| b == 0), "unexpected relay padding");
    local::decode(body)
}

fn invoices(agents: &[Agent]) -> Result<Vec<Invoice>> {
    let inbox = Mailbox::start(agents.len(), INVOICE_PACKET)?;
    for agent in agents {
        agent.register(inbox.address())?;
    }
    let mut invoices = inbox
        .collect()?
        .into_iter()
        .map(unpack::<Invoice>)
        .collect::<Result<Vec<_>>>()?;
    invoices.sort_unstable_by_key(|i| i.owner);
    Ok(invoices)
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
    for agent in agents {
        agent.prove()?;
    }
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
        verifier_id: agg_verifier_id(PARTICIPANTS, VERIFIER),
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
) -> Result<()> {
    ensure!(
        chain.blocks.len() == READY as usize
            && funders.len() == PARTICIPANTS
            && receivers.len() + PARTICIPANTS == EXITS
    );
    funders.sort_unstable_by_key(|(row, _)| row.source.point);
    let (rows, payers): (Vec<_>, Vec<_>) = funders.into_iter().unzip();
    let directory = Directory {
        payers: invoices(&payers)?,
        receivers: invoices(receivers)?,
    };
    let wallets = payers.iter().chain(receivers).cloned().collect::<Vec<_>>();
    for wallet in &wallets {
        wallet.begin(chain, &rows, &directory)?;
    }
    let prepare = |layer| -> Result<Envelope> {
        let env = aggregate(store, &payers, layer)?;
        for wallet in &wallets {
            wallet.apply(&env)?;
        }
        Ok(env)
    };
    let batches = [prepare(1)?, prepare(2)?];
    let start = Instant::now();
    for wallet in &wallets {
        wallet.close()?;
    }
    let mut claims = submissions::<Vec<u8>>(&wallets)?
        .into_iter()
        .map(|bytes| {
            let env = Envelope::decode(&bytes)?;
            Ok((claim(&env)?, env))
        })
        .collect::<Result<Vec<_>>>()?;
    claims.sort_unstable_by_key(|(dest, _)| *dest);
    let claims = claims.into_iter().map(|(_, env)| env).collect();
    let transcript = Transcript { batches, claims };
    let mut ledger = chain.deposits()?.ledger;
    transcript.apply(&mut ledger, &rows)?;
    let parts = transcript.pack()?;
    let (bytes, proofs) = transcript.size()?;
    println!(
        "six withdrawal proofs in {:.2?}   {bytes} envelope bytes   {proofs} proof bytes",
        start.elapsed()
    );
    for wallet in &wallets {
        wallet.approve(parts.bytes())?;
    }
    println!("all six wallets verified two layers and their own withdrawal, settlement pending");
    let mut pending = vec![];
    for (i, agent) in payers.iter().enumerate() {
        println!(
            "signing four publication fragments for funder {}/{}",
            i + 1,
            PARTICIPANTS
        );
        let signed = agent.publish()?;
        ensure!(signed.len() == PARTS);
        pending.extend(signed);
    }
    for (i, tx) in relay::deliver(pending)?.iter().enumerate() {
        node.broadcast_and_mine(tx, READY + 1 + i as u32, fee(&tx.output))?;
    }
    let published = Chain::read(node)?;
    let proposal = published.proposed()?;
    ensure!(
        published.blocks.len() == PUBLISHED as usize
            && proposal.carriers.parts.bytes() == parts.bytes()
            && proposal.carriers.rows == rows
    );
    for agent in &payers {
        agent.accept(&published)?;
    }
    let coins = &proposal.carriers.coins;
    let outputs = proposal.outputs;
    let tx = relay::assembled(authorize(coins, &payers, outputs.clone())?)?;
    let cost = verify_inputs(coins, &tx, &outputs)?;
    node.broadcast_and_mine(&tx, SETTLED, cost)?;
    println!(
        "joint settlement confirmed   {} inputs   {} withdrawals   {} vB   {cost} miner sats",
        tx.input.len(),
        EXITS,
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
