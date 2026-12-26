//! Verify the public claims using two independent node processes and no wallets.
use super::*;
use bitcoin::{Amount, Witness};
use glyphteck_shrincs::authorization;
use std::collections::HashSet;

fn payment(proposal: &Proposal) -> Result<&glyphteck_pool::Spend> {
    let Action::Spend(s) = &proposal.action else {
        anyhow::bail!("expected spend")
    };
    Ok(s)
}

fn changed(tx: &Transaction, index: usize, item: usize) -> Result<Transaction> {
    let mut tx = tx.clone();
    let input = tx.input.get_mut(index).context("input")?;
    let mut stack = input.witness.to_vec();
    let bytes = stack.get_mut(item).context("witness")?;
    *bytes.last_mut().context("empty witness")? ^= 1;
    input.witness = Witness::from_slice(&stack);
    Ok(tx)
}

fn signature(node: &Node, tx: &Transaction, prevout: &TxOut, short: bool) -> Result<usize> {
    let i = tx.input.len().checked_sub(1).context("missing input")?;
    let len = authorization(&tx.input[i], prevout, short)?;
    node.require_bad_signature(&changed(tx, i, 0)?)?;
    Ok(len)
}

fn reject(node: &Node, h: &History, tx: &Transaction) -> Result<()> {
    ensure!(h.check(tx).is_err(), "public verifier accepted a mutation");
    node.require_bad_pool_spend(tx)
}

fn exercise_exit(node: &Node, h: &History, tx: &Transaction) -> Result<()> {
    ensure!(
        tx.input.len() == 1 && tx.output.len() == 2,
        "expected a unilateral exit"
    );
    let mut redirect = tx.clone();
    redirect.output[1].script_pubkey = tx.output[0].script_pubkey.clone();
    reject(node, h, &redirect)?;
    let mut replace = tx.clone();
    replace.output[0].script_pubkey = h.coin().script_pubkey;
    reject(node, h, &replace)?;
    let mut inflate = tx.clone();
    inflate.output[0].value -= Amount::ONE_SAT;
    inflate.output[1].value += Amount::ONE_SAT;
    reject(node, h, &inflate)?;
    let mut fee = tx.clone();
    fee.output[0].value -= Amount::ONE_SAT;
    reject(node, h, &fee)?;
    let mut no_proof = tx.clone();
    no_proof.input[0].witness.clear();
    reject(node, h, &no_proof)
}

fn describe(tx: &Transaction, fee: u64, signature: usize, proof: usize, title: &str) {
    println!(
        "{title} {}  {} vB, {} WU, {} bytes, {fee} sats, {proof} proof bytes, {signature} signature bytes",
        tx.compute_txid(),
        tx.vsize(),
        tx.weight().to_wu(),
        serialize(tx).len()
    );
}

impl Transcript {
    pub fn replay(&self) -> Result<()> {
        ensure!(
            self.blocks.len() == DELIVERED as usize,
            "unexpected chain length"
        );
        let attack: Block = deserialize(&hex::decode(&self.unauthorized_block)?)?;
        let alternative: Transaction = deserialize(&hex::decode(&self.competing_withdrawal)?)?;

        let reference = Node::start()?;
        import(&reference, &self.blocks[..BATCH as usize])?;
        reference.submit(&self.unauthorized_block)?;
        ensure!(reference.rpc.tip()?.hash == attack.block_hash());
        reference.stop()?;

        let node = Node::pool()?;
        import(&node, &self.blocks[..FUNDING as usize])?;
        let parent = mined(&node, FUNDING)?;
        ensure!(parent.output.len() == 6 && parent.input.len() == 1);
        let distinct: HashSet<_> = parent.output[..5]
            .iter()
            .map(|o| &o.script_pubkey)
            .collect();
        ensure!(distinct.len() == 5, "reused a one-use key");
        ensure!(parent.output[5].script_pubkey.is_p2tr());
        let coinbase = node.block(1)?;
        let source = coinbase.coinbase().context("coinbase")?;
        let prev = parent.input[0].previous_output;
        ensure!(prev.txid == source.compute_txid());
        let funded = source
            .output
            .get(prev.vout as usize)
            .context("taproot funding coin")?;
        ensure!(funded.script_pubkey.is_p2tr());
        let fee = funded
            .value
            .checked_sub(parent.output.iter().map(|o| o.value).sum())
            .context("fee")?;
        describe(&parent, fee.to_sat(), 64, 0, "taproot funding");

        let candidate = |height: u32| -> Result<Transaction> {
            let raw = &self.blocks[(height - 1) as usize];
            let block: Block = deserialize(&hex::decode(raw)?)?;
            ensure!(block.txdata.len() == 2);
            Ok(block.txdata[1].clone())
        };
        let commit = |height: u32, tx: &Transaction| -> Result<()> {
            node.submit(&self.blocks[(height - 1) as usize])?;
            ensure!(node.rpc.tip()?.height == height && mined(&node, height)? == *tx);
            Ok(())
        };
        let authorization = |height: u32, tx: &Transaction| -> Result<usize> {
            let i = (height - OPEN) as usize;
            let prev = tx
                .input
                .last()
                .context("missing funding input")?
                .previous_output;
            ensure!(prev == OutPoint::new(parent.compute_txid(), i as u32));
            signature(&node, tx, &parent.output[i], true)
        };
        let genesis = candidate(OPEN)?;
        let mut h = History::from_opening(&genesis)?;
        ensure!(h.balance() == DEPOSIT);
        node.require_spendable(&genesis)?;
        let sig = authorization(OPEN, &genesis)?;
        describe(
            &genesis,
            parent.output[0].value.to_sat() - DEPOSIT,
            sig,
            0,
            "opening",
        );
        commit(OPEN, &genesis)?;

        for height in OPEN + 1..=EXIT {
            let tx = candidate(height)?;
            h.check(&tx)?;
            node.require_spendable(&tx)?;
            let p = Proposal::read(&tx)?;
            let sig = if height < EXIT {
                ensure!(tx.input.len() == 2);
                authorization(height, &tx)?
            } else {
                0
            };
            let old = h.balance();
            let (label, fee) = if height < SINGLE {
                let Action::Deposit(d) = &p.action else {
                    anyhow::bail!("missing deposit")
                };
                ensure!(d.sats == DEPOSIT);
                (
                    "deposit",
                    parent.output[(height - OPEN) as usize].value.to_sat() - d.sats,
                )
            } else {
                for item in 0..4 {
                    reject(&node, &h, &changed(&tx, 0, item)?)
                        .with_context(|| format!("witness {item} at height {height}"))?;
                }
                let s = payment(&p)?;
                if height == EXIT {
                    ensure!(
                        s.fee == EXIT_FEE
                            && s.payout.context("missing withdrawal")?.sats == WITHDRAW
                    );
                    ensure!(s.notes.len() == 1 && s.anchor == h.notes().len() as u32);
                    exercise_exit(&node, &h, &tx)?;
                    ("unilateral exit", s.fee)
                } else {
                    ensure!(s.payout.is_none() && s.fee == 0 && s.anchor == 3);
                    let label = if height == SINGLE {
                        ensure!(s.notes.len() == 2);
                        h.check(&alternative)?;
                        node.require_spendable(&alternative)?;
                        let other = Proposal::read(&alternative)?;
                        ensure!(
                            payment(&other)?.payout.is_some()
                                && payment(&other)?.nullifier == s.nullifier
                        );
                        "single payment"
                    } else {
                        ensure!(s.notes.len() == MAX_OUTPUTS && h.notes().len() == 5);
                        println!(
                            "batch references 3 notes at a 5-note tip, {:.2} vB per intended recipient including change overhead",
                            tx.vsize() as f64 / PUBLISHED as f64
                        );
                        "batched payment"
                    };
                    (
                        label,
                        parent.output[(height - OPEN) as usize].value.to_sat(),
                    )
                }
            };
            describe(&tx, fee, sig, p.proof.len(), label);
            commit(height, &tx)?;
            h.apply(&tx)?;
            if height == SINGLE {
                ensure!(h.balance() == old);
                let Err(e) = h.build(&Proposal::read(&alternative)?, None) else {
                    anyhow::bail!("second spend survived refresh")
                };
                ensure!(e.to_string().contains("spent note"));
            } else if height == BATCH {
                ensure!(h.balance() == old && h.balance() == 3 * DEPOSIT);
                let [_, theft] = attack.txdata.as_slice() else {
                    anyhow::bail!("control block")
                };
                ensure!(
                    theft.input.len() == 1
                        && theft.input[0].previous_output == h.tip()
                        && theft.input[0].witness.is_empty()
                        && theft.input[0].script_sig.is_empty()
                );
                ensure!(theft.output.len() == 1 && theft.output[0].value.to_sat() == old - 1_000);
                let reason = node.require_invalid_block(&attack)?;
                println!(
                    "same proofless spend mined under unmodified hashcover, rejected by the pool node ({reason})"
                );
            }
        }

        let exit = candidate(EXIT)?;
        let cash = candidate(DELIVERED)?;
        ensure!(
            cash.input.len() == 1
                && cash.input[0].previous_output == OutPoint::new(exit.compute_txid(), 1)
        );
        ensure!(cash.output.len() == 1 && cash.output[0].value.to_sat() == WITHDRAW - CASH_FEE);
        node.require_spendable(&cash)?;
        let sig = signature(&node, &cash, &exit.output[1], false)?;
        commit(DELIVERED, &cash)?;
        describe(&cash, CASH_FEE, sig, 0, "payout spent");
        ensure!(h.balance() == 3 * DEPOSIT - WITHDRAW - EXIT_FEE);
        println!(
            "[{}] {} blocks, {} sats remain locked. conflicting spend, altered verifier_id, signatures, witnesses, successor, payout and fee refused",
            h.profile().name(),
            self.blocks.len(),
            h.balance()
        );
        node.stop()
    }
}
