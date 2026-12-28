//! Groth16 comparison only. Public setup material makes this an insecure
//! test vector. The pin matches docs/TEST_VECTORS.md at the upstream revision.
use super::*;
use ark_ff::UniformRand;
use sb_circuit::TransferParams;
use sb_circuit::{TransferVerifier, vk_sha256};
use sb_core::address::Network;
use sb_core::{
    Fr,
    envelope::{CANDIDATE_PREFIX, MintEnvelope, PROOF_LEN},
    event::EventKind,
    keys::Seed,
    note::NotePlaintext,
};
use sb_indexer::{Deployment, Setup, deployment::DevBoundary};
use sb_indexer::{Indexer, ReplayState};
use sb_wallet::{K_WALLET, Wallet};

pub(super) struct Groth16(TransferParams);

fn wallet(seed: &[u8; 32]) -> Wallet {
    Wallet::from_seed(Seed(*seed), Network::Regtest, NAME)
}

fn development(vault: &ScriptBuf, first: u32, carrier: CarrierMode) -> Result<Deployment> {
    ensure!(vault.is_p2tr());
    let mut transfer_vk_sha256 = [0u8; 32];
    hex::decode_to_slice(
        "557bfd07445b0ff4478db4fa52b2868ef675e7aa64c0e67603ab3cb72fdfc826",
        &mut transfer_vk_sha256,
    )?;
    Ok(Deployment {
        profile: sb_core::PROFILE_VERSION.into(),
        name: NAME.into(),
        network: Network::Regtest,
        activation_height: first,
        const_salt: Deployment::derive_const_salt(NAME),
        transfer_vk_sha256,
        setup: Setup::InsecureSeed { seed: [0; 32] },
        window_w: 100,
        k_min: super::super::SETTLEMENT_DEPTH,
        anchor_depth: K_WALLET,
        boundary: Some(DevBoundary {
            vault_script_hex: vault.to_hex_string(),
            operator_address: None,
        }),
        swap: None,
        batch: None,
        carrier,
    })
}

fn balance(wallet: &mut Wallet, index: &Indexer) -> Result<u64> {
    wallet.scan(
        &index.deployment.const_salt_fr(),
        &index.state.events,
        &index.state.nullifiers,
    )?;
    Ok(wallet.balance())
}

impl Protocol for Groth16 {
    const FAMILY: Family = Family::Groth16;
    const PREFIX: &'static [u8] = &CANDIDATE_PREFIX;
    const PROOF: usize = PROOF_LEN;
    const DEPTH: u32 = K_WALLET;
    type Index = Indexer;

    fn load(vault: &ScriptBuf, first: u32) -> Result<Self> {
        Ok(Self(
            development(vault, first, CarrierMode::OpReturn)?.params(std::path::Path::new("."))?,
        ))
    }
    fn open(&self, vault: &ScriptBuf, first: u32, mode: CarrierMode) -> Result<Indexer> {
        let deployment = development(vault, first, mode)?;
        ensure!(vk_sha256(self.0.vk()) == deployment.transfer_vk_sha256);
        Ok(Indexer::new(
            deployment,
            TransferVerifier::new(self.0.vk().clone()),
            ReplayState::new(),
        ))
    }
    fn sync(index: &mut Indexer, node: &Node) -> Result<Progress> {
        let status = index.sync(&node.rpc)?;
        ensure!(status.rejected == 0, "Groth16 replay rejected an envelope");
        Ok(Progress {
            tip: status.tip,
            accepted: status.accepted,
            rollback: status.rolled_back_to,
        })
    }
    fn mint(seed: &[u8; 32]) -> Vec<u8> {
        let a = wallet(seed).default_address();
        MintEnvelope {
            note: NotePlaintext {
                value: VALUE,
                d: a.d,
                rseed: Fr::rand(&mut OsRng),
            },
            pk_d: a.pk_d,
        }
        .to_bytes()
        .to_vec()
    }
    fn send(
        &self,
        index: &Indexer,
        from: &[u8; 32],
        to: &[u8; 32],
        count: usize,
    ) -> Result<Vec<u8>> {
        let tip = index.state.last_height().context("no confirmed mint")?;
        let height = sb_wallet::anchor_for(tip, index.deployment.anchor_depth);
        let size = index.state.size_at(height).context("missing anchor")?;
        ensure!(size == count as u64);
        let mut payer = wallet(from);
        ensure!(balance(&mut payer, index)? == VALUE);
        let payment = payer.build_send(
            &self.0,
            &index.deployment.const_salt,
            &index.state.tree,
            height,
            size,
            wallet(to).default_address(),
            PAYMENT,
            &mut OsRng,
        )?;
        Ok(payment.envelope.to_bytes().to_vec())
    }
    fn balance(index: &Indexer, seed: &[u8; 32]) -> Result<u64> {
        balance(&mut wallet(seed), index)
    }
    fn verify(index: &Indexer, schedule: &Schedule) -> Result<()> {
        let backing = index.state.backing(schedule.payment);
        ensure!(backing.halt().is_none() && backing.supply == schedule.count as u64 * VALUE);
        check_events(
            schedule,
            index.state.events.iter().map(|e| {
                (
                    e.height,
                    e.kind == EventKind::Mint,
                    e.kind == EventKind::Transfer,
                    e.v_pub,
                )
            }),
        )
    }
}
