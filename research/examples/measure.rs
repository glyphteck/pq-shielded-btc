//! Offline measurement of the exact proof frames from the public regtest round.
//! Block validation, mempool policy and wallet recovery are separate experiments.
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Block, OutPoint, TxOut,
    consensus::{Encodable, deserialize, serialize},
    hashes::{Hash, sha256},
};
use glyphteck_binding::Context as Spend;
use glyphteck_proof_research::funded::Round;
use glyphteck_regtest::round;
use std::{collections::BTreeMap, env, path::Path, time::Instant};

fn main() -> Result<()> {
    let path = env::args_os()
        .nth(1)
        .context("specify the research block file")?;
    let transcript: Round = round::read(Path::new(&path))?;
    let mut coins = BTreeMap::<OutPoint, TxOut>::new();
    let mut frames = Vec::new();
    println!("height inputs weight vbytes seal_bytes journal_bytes journal_sha256 control_id");
    for (i, raw) in transcript.blocks().iter().enumerate() {
        let block: Block = deserialize(&hex::decode(raw)?)?;
        for mut tx in block.txdata {
            let txid = tx.compute_txid();
            if !tx.is_coinbase() {
                let spent = tx
                    .input
                    .iter()
                    .map(|input| {
                        coins
                            .remove(&input.previous_output)
                            .context("missing previous output")
                    })
                    .collect::<Result<Vec<_>>>()?;
                // A single proof authorizes the state coin. A deposit's first
                // input carries an independent signature, omitted from the journal.
                if let Some(index) = spent
                    .iter()
                    .position(|prev| glyphteck_binding::is_proof(prev.script_pubkey.as_bytes()))
                {
                    let weight = tx.weight().to_wu();
                    let vbytes = tx.vsize();
                    let witness = std::mem::take(&mut tx.input[index].witness);
                    ensure!(witness.len() == 4);
                    for input in &mut tx.input {
                        input.witness.clear();
                    }
                    let ctx = Spend::from_spend(
                        &tx,
                        &spent,
                        witness[0].try_into()?,
                        &witness[1],
                        &witness[2],
                    )
                    .context("proof context")?;
                    ensure!(
                        ctx.inputs
                            .iter()
                            .filter(|input| input.state.is_some())
                            .count()
                            == 1
                    );
                    let journal = ctx.journal();
                    // A succinct proof still carries a public control ID.
                    // Report it so readers can compare join and resolve
                    // even when both proofs occupy the same space.
                    let receipt = glyphteck_verifier::recursive(ctx.image, &journal, &witness[3])
                        .context("invalid proof receipt")?;
                    println!(
                        "{} {} {weight} {vbytes} {} {} {} {}",
                        i + 1,
                        spent.len(),
                        witness[3].len(),
                        journal.len(),
                        sha256::Hash::hash(&journal),
                        hex::encode(receipt.control_id.as_bytes())
                    );
                    let mut frame = serialize(&tx);
                    spent.consensus_encode(&mut frame)?;
                    witness.consensus_encode(&mut frame)?;
                    frames.push(frame);
                }
            }
            for (vout, output) in tx.output.into_iter().enumerate() {
                let point = OutPoint::new(txid, u32::try_from(vout)?);
                ensure!(coins.insert(point, output).is_none());
            }
        }
    }
    ensure!(!frames.is_empty());
    let mut samples = Vec::new();
    for _ in 0..5 {
        for frame in &frames {
            let start = Instant::now();
            // SAFETY: the complete serialized frame is contiguous and lives through this call.
            let valid =
                unsafe { glyphteck_verifier::glyphteck_verify_proof(frame.as_ptr(), frame.len()) };
            let elapsed = start.elapsed();
            ensure!(valid, "proof verification failed");
            samples.push(elapsed.as_secs_f64() * 1000.0);
        }
    }
    samples.sort_by(f64::total_cmp);
    let n = samples.len();
    println!(
        "{} frames   {n} checks   median {:.3} ms   maximum observed {:.3} ms",
        frames.len(),
        (samples[(n - 1) / 2] + samples[n / 2]) / 2.0,
        samples[n - 1]
    );
    Ok(())
}
