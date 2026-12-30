//! Local proof production for any program using the transaction binding.
//! The prover speaks to the specified local r0vm executable. It has no application registry.
use anyhow::{Result, ensure};
use bitcoin::{
    Transaction, TxOut, Witness,
    consensus::{Encodable, serialize},
};
use glyphteck_binding::{Context, Hash, MAX_DATA_BYTES, MAX_JOURNAL_BYTES};
use risc0_binfmt::ProgramBinary;
use risc0_zkos_v1compat::V1COMPAT_ELF;
use risc0_zkvm::{
    ExecutorEnv, ExternalProver, InnerReceipt, Prover, ProverOpts, SessionStats, sha::Digest,
};
use std::{
    path::Path,
    time::{Duration, Instant},
};

pub struct Program {
    id: Hash,
    binary: Vec<u8>,
}

pub struct Proof {
    pub witness: Witness,
    /// Local measurements only. The witness carries no performance data.
    pub stats: SessionStats,
    pub prover_time: Duration,
    pub receipt_check_time: Duration,
}

/// Verify the proof for one last state input using the node's exact frame.
/// The caller authenticates the funding coins, optional personal signature,
/// application and output template separately.
pub fn verify_transaction(tx: &Transaction, spent: &[TxOut]) -> Result<()> {
    ensure!(tx.input.len() == spent.len() && !spent.is_empty());
    let (last, earlier) = spent.split_last().expect("nonempty inputs");
    ensure!(
        glyphteck_binding::is_proof(last.script_pubkey.as_bytes())
            && earlier
                .iter()
                .all(|coin| !glyphteck_binding::is_proof(coin.script_pubkey.as_bytes())),
        "expected one state input last"
    );
    let mut bare = tx.clone();
    for input in &mut bare.input {
        input.witness.clear();
    }
    let witness = &tx.input[spent.len() - 1].witness;
    let mut frame = serialize(&bare);
    spent.to_vec().consensus_encode(&mut frame)?;
    witness.consensus_encode(&mut frame)?;
    // SAFETY: this immutable vector lives for the complete verifier call.
    let valid = unsafe { glyphteck_verifier::glyphteck_verify_proof(frame.as_ptr(), frame.len()) };
    ensure!(valid, "invalid payment certificate");
    Ok(())
}

impl Program {
    pub fn from_elf(guest: &[u8]) -> Result<Self> {
        let program = ProgramBinary::new(guest, V1COMPAT_ELF);
        let id = program.compute_image_id()?.as_bytes().try_into()?;
        Ok(Self {
            id,
            binary: program.encode(),
        })
    }

    pub fn id(&self) -> Hash {
        self.id
    }

    /// The guest receives a u32 byte length followed by the caller's private request.
    /// Return a complete Bitcoin witness only after verifying the exact spend journal locally.
    pub fn prove(&self, r0vm: &Path, ctx: &Context, input: &[u8]) -> Result<Proof> {
        self.execute(r0vm, ctx, input, None)
    }

    /// Supply a verified recursive receipt. The guest independently
    /// selects the required image and journal with env::verify.
    pub fn compose(
        &self,
        r0vm: &Path,
        ctx: &Context,
        input: &[u8],
        image: Hash,
        journal: &[u8],
        seal: &[u8],
    ) -> Result<Proof> {
        let receipt = glyphteck_verifier::recursive(image, journal, seal)
            .ok_or_else(|| anyhow::anyhow!("invalid authorization receipt"))?;
        self.execute(
            r0vm,
            ctx,
            input,
            Some(risc0_zkvm::InnerAssumptionReceipt::Succinct(receipt)),
        )
    }

    fn execute(
        &self,
        r0vm: &Path,
        ctx: &Context,
        input: &[u8],
        inner: Option<risc0_zkvm::InnerAssumptionReceipt>,
    ) -> Result<Proof> {
        let journal = ctx.journal();
        ensure!(
            ctx.image == self.id
                && journal.len() <= MAX_JOURNAL_BYTES
                && ctx.data.len() <= MAX_DATA_BYTES
        );
        let mut builder = ExecutorEnv::builder();
        if let Some(receipt) = inner {
            builder.add_assumption(receipt);
        }
        let executor = builder
            .segment_limit_po2(17)
            .session_limit(Some(1 << 24))
            .write_slice(&[u32::try_from(input.len())?])
            .write_slice(input)
            .build()?;
        let prover = ExternalProver::new("local", r0vm);
        let start = Instant::now();
        let info = prover.prove_with_opts(executor, &self.binary, &ProverOpts::succinct())?;
        let received = Instant::now();
        info.receipt.verify(Digest::from_bytes(self.id))?;
        ensure!(
            info.receipt.journal.bytes == journal,
            "different spend journal"
        );
        let InnerReceipt::Succinct(receipt) = info.receipt.inner else {
            anyhow::bail!("expected a recursive STARK");
        };
        let seal = glyphteck_verifier::seal(receipt, self.id, &journal)
            .ok_or_else(|| anyhow::anyhow!("unexpected recursive proof profile"))?;
        let receipt_check_time = received.elapsed();
        let states: Vec<u8> = ctx
            .inputs
            .iter()
            .filter_map(|i| i.state)
            .flatten()
            .collect();
        Ok(Proof {
            witness: Witness::from_slice(&[self.id.as_slice(), &states, &ctx.data, &seal]),
            stats: info.stats,
            prover_time: received.duration_since(start),
            receipt_check_time,
        })
    }
}
