//! Verify every application transaction, withdrawal and personal spend
//! using only public blocks. Never accept the local plan as chain data.
use super::{settlement::Live, *};
use crate::{chain, p2mr, participant::collection};
use glyphteck_regtest::{Engine, RegtestNode as Node};
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Recording {
    pub blocks: Vec<String>,
}

struct Costs {
    proofs: u64,
    retained: u64,
    fees: u64,
    collected: u64,
}

fn verify_sweep(node: &Node, height: u32, coin: &Coin) -> Result<(Transaction, Coin)> {
    let sweep = funding::at(node, height)?;
    let [out] = sweep.output.as_slice() else {
        anyhow::bail!("expected one new owner output")
    };
    let script = out.script_pubkey.as_bytes();
    ensure!(script.len() == 34 && script.starts_with(&[0x52, 32]));
    let expected = collection(coin.point, script[2..].try_into()?, coin.sats())?;
    ensure!(
        sweep.compute_txid() == expected.compute_txid(),
        "wrong owner spend"
    );
    p2mr::verify_owner(&sweep, std::slice::from_ref(&coin.output))?;
    let collected = Coin::at(&sweep, 0)?;
    ensure!(!node.unspent(coin)? && node.unspent(&collected)?);
    Ok((sweep, collected))
}

impl Recording {
    pub(super) fn replay(&self) -> Result<()> {
        self.check().map(|_| ())
    }

    /// Compare private expectations only after public replay has independently
    /// checked the entire history. No expectation is written to the recording.
    pub(super) fn verify_budget(&self, costs: &Budget) -> Result<()> {
        let result = self.check()?;
        let collected = costs
            .withdrawals
            .iter()
            .map(|c| c.collected_sats)
            .sum::<u64>();
        ensure!(
            result.proofs == costs.on_chain_proofs as u64
                && result.retained == costs.retained_sats
                && result.fees == costs.miner_sats
                && result.collected == collected,
            "recording disagrees with wallet budgets"
        );
        Ok(())
    }

    fn check(&self) -> Result<Costs> {
        let started = Instant::now();
        let image = Images::pinned()?.rolling;
        let node = Node::import(Engine::Proof, &self.blocks)?;
        let end = node.height()?;
        ensure!(
            node.blocks(end)? == self.blocks,
            "different confirmed history"
        );
        let funding::History {
            mut live,
            deposits: count,
            deposited,
            updates,
            unrelated,
            withdrawals,
            proof_bytes,
            mut vbytes,
            mut fees,
        } = funding::read(&node, end, |_| Ok(()))?;
        ensure!(
            unrelated == withdrawals.len(),
            "unaccounted transaction in recording"
        );
        ensure!(
            updates > withdrawals.len() as u64,
            "missing private payment"
        );
        let proofs = count - 1 + updates;
        let retained = live.book.tip().balance;
        let mut withdrawn = 0;
        let mut collected = 0;
        let mut outputs = Vec::new();
        // The experiment collects each withdrawal in its next block.
        // The wallet reader itself follows arbitrary intervening traffic.
        for (height, coin) in &withdrawals {
            let (sweep, output) = verify_sweep(&node, height + 1, coin)?;
            withdrawn += coin.sats();
            fees += chain::owner_fee(&sweep);
            vbytes += sweep.vsize();
            collected += output.sats();
            outputs.push(output);
        }
        ensure!(
            deposited == retained + withdrawn + updates * PROOF_FEE,
            "unbalanced backing"
        );
        if let Some(backing) = live.active() {
            ensure!(node.unspent(backing)?);
        }
        let (height, payout) = withdrawals.last().context("no withdrawal")?;
        let collected_last = outputs.last().context("no collection")?;
        ensure!(
            *height + 1 == end,
            "expected the last withdrawal and collection"
        );
        let exit = funding::at(&node, *height)?;
        let inputs = node.spent_inputs(&exit, node.header(*height)?.block_hash())?;
        let [prior] = inputs.as_slice() else {
            anyhow::bail!("expected a withdrawal")
        };
        let last = live.book.tip().id;
        node.check_rollback(*height, |short| {
            live.book.disconnect(last)?;
            ensure!(!short.unspent(collected_last)? && !short.unspent(payout)?);
            ensure!(
                short.unspent(prior)?
                    && prior.sats() == live.book.tip().balance
                    && prior.output.script_pubkey.as_bytes()
                        == lock(image, live.book.state()?.root())
            );
            for collected in &outputs[..outputs.len() - 1] {
                ensure!(short.unspent(collected)?, "earlier collection changed");
            }
            Ok(())
        })?;
        let mut restored = Live::resume(live.book, prior.clone(), image)?;
        restored.confirm(&exit, None)?;
        ensure!(
            restored.book.tip().id == last
                && restored.endpoint == live.endpoint
                && restored.withdrawal(&exit)? == *payout
                && node.unspent(collected_last)?,
            "reconsidered withdrawal differs from original"
        );
        node.stop()?;
        println!(
            "{count} individual deposits   {proofs} live updates   {proof_bytes} published proof bytes   {vbytes} vB   {fees} miner sats"
        );
        println!(
            "{retained} sats remain   {withdrawn} sats withdrawn   {collected} sats collected   {:.3}s including fresh node and rollback",
            started.elapsed().as_secs_f64()
        );
        Ok(Costs {
            proofs,
            retained,
            fees,
            collected,
        })
    }
}
