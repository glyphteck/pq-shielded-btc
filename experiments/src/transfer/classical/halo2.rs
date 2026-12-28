//! Halo 2, upstream family A. Its deployment pins the verifier.
use super::super::{Network, anchor, balance, development};
use super::*;
use ff::Field;
use sba_circuit::TransferParams;
use sba_core::{
    Fp,
    envelope::{CANDIDATE_PREFIX, MintEnvelope, PROOF_LEN},
    event::EventKind,
    keys::Seed,
    note::NotePlaintext,
};
use sba_indexer::{Indexer, ReplayState};
use sba_wallet::{K_WALLET, Wallet};

pub(super) struct Halo2(TransferParams);

fn wallet(seed: &[u8; 32]) -> Wallet {
    Wallet::from_seed(Seed(*seed), Network::Regtest, NAME)
}

impl Protocol for Halo2 {
    const FAMILY: Family = Family::Halo2;
    const PREFIX: &'static [u8] = &CANDIDATE_PREFIX;
    const PROOF: usize = PROOF_LEN;
    const DEPTH: u32 = K_WALLET;
    type Index = Indexer;

    fn load(vault: &ScriptBuf, first: u32) -> Result<Self> {
        Ok(Self(
            development(vault, first, CarrierMode::OpReturn)?.params()?,
        ))
    }
    fn open(&self, vault: &ScriptBuf, first: u32, mode: CarrierMode) -> Result<Indexer> {
        let deployment = development(vault, first, mode)?;
        Ok(Indexer::new(
            deployment,
            self.0.verifier(),
            ReplayState::new(),
        ))
    }
    fn sync(index: &mut Indexer, node: &Node) -> Result<Progress> {
        let status = index.sync(&node.rpc)?;
        ensure!(status.rejected == 0, "Halo 2 replay rejected an envelope");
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
                rseed: Fp::random(OsRng),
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
        let (height, size) = anchor(index)?;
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
