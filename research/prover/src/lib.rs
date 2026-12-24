//! Local proof production for any program using the transaction binding.
//! The prover speaks to the specified local r0vm executable. It has no application registry.
use anyhow::{Result, ensure};
use bitcoin::Witness;
use glyphteck_binding::{Context, Hash, MAX_DATA_BYTES, MAX_JOURNAL_BYTES};
use risc0_binfmt::ProgramBinary;
use risc0_zkos_v1compat::V1COMPAT_ELF;
use risc0_zkvm::{ExecutorEnv, ExternalProver, InnerReceipt, Prover, ProverOpts, sha::Digest};
use std::path::Path;

pub struct Program {
    id: Hash,
    binary: Vec<u8>,
}

pub struct Proof {
    pub witness: Witness,
    pub cycles: u64,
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
        let journal = ctx.journal();
        ensure!(
            ctx.image == self.id
                && journal.len() <= MAX_JOURNAL_BYTES
                && ctx.data.len() <= MAX_DATA_BYTES
        );
        let executor = ExecutorEnv::builder()
            .segment_limit_po2(17)
            .session_limit(Some(1 << 24))
            .write_slice(&[u32::try_from(input.len())?])
            .write_slice(input)
            .build()?;
        let prover = ExternalProver::new("local", r0vm);
        let info = prover.prove_with_opts(executor, &self.binary, &ProverOpts::succinct())?;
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
        let states: Vec<u8> = ctx
            .inputs
            .iter()
            .filter_map(|i| i.state)
            .flatten()
            .collect();
        Ok(Proof {
            witness: Witness::from_slice(&[self.id.as_slice(), &states, &ctx.data, &seal]),
            cycles: info.stats.total_cycles,
        })
    }
}
