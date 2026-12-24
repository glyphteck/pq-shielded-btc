//! Wallet and guest rules. The node does not depend on this crate.
#![no_std]
extern crate alloc;

mod index;
#[path = "../../../delivery/src/layout.rs"]
mod layout;
pub mod pool;
pub mod split;

use alloc::vec::Vec;
use borsh::{BorshDeserialize, BorshSerialize};
use glyphteck_binding::{Coin, Context, Hash, hash, lock};

pub fn owner(secret: Hash) -> Hash {
    hash(b"shielded/owner/v1\0", &secret)
}

/// Pay-to-Merkle-Root (BIP 360) carries the wallet's chosen script tree.
pub fn p2mr(root: Hash) -> Vec<u8> {
    let mut script = Vec::from([0x52, 32]);
    script.extend(root);
    script
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Note {
    pub owner: Hash,
    pub value: u64,
    pub blind: Hash,
}

impl Note {
    pub fn tag(&self) -> Hash {
        hash(b"shielded/hidden/v1\0", &(self.owner, self.blind))
    }

    pub fn commitment(&self) -> Hash {
        commitment(self.tag(), self.value)
    }
}

fn commitment(tag: Hash, value: u64) -> Hash {
    hash(b"shielded/note/v1\0", &(tag, value))
}

#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct Delivery {
    pub commitment: Hash,
    pub memo: Vec<u8>,
}

impl Delivery {
    pub fn valid(&self) -> bool {
        self.memo.len() == layout::MEMO_BYTES
    }
}

#[derive(Clone, Copy, BorshSerialize, BorshDeserialize)]
pub struct Payout {
    pub sats: u64,
    pub root: Hash,
}

pub struct Effect<S> {
    pub next: Option<S>,
    pub outputs: Vec<Coin>,
}

/// Shared plumbing for these two applications. Each program defines its own accounting,
/// state commitment and private authorization. Other programs only need the spend binding.
pub trait Payment: Sized + Clone + BorshSerialize + BorshDeserialize {
    type Genesis: BorshSerialize + BorshDeserialize;
    type Event: BorshSerialize + BorshDeserialize;
    type Secrets: BorshSerialize + BorshDeserialize;

    fn open(
        txid: Hash,
        vout: u32,
        available: u64,
        data: &Self::Genesis,
    ) -> Option<(Self, Option<Payout>)>;
    fn root(&self) -> Hash;
    fn witness(&self, event: &Self::Event, secrets: &Self::Secrets) -> Option<Self>;
    fn advance(
        &self,
        event: &Self::Event,
        credit: Option<u64>,
        available: u64,
    ) -> Option<(Option<Self>, Option<Payout>)>;
    fn authorize(
        &self,
        event: &Self::Event,
        secrets: &Self::Secrets,
        balance: u64,
        fee: u64,
    ) -> bool;

    fn plan(
        &self,
        image: Hash,
        balance: u64,
        funding: Option<u64>,
        fee: u64,
        event: &Self::Event,
    ) -> Option<Effect<Self>> {
        let credit = match funding {
            Some(sats) if sats > fee => Some(sats - fee),
            Some(_) => return None,
            None => None,
        };
        let available = balance
            .checked_add(funding.unwrap_or(0))?
            .checked_sub(fee)?;
        let (next, payout) = self.advance(event, credit, available)?;
        Effect::plan(image, available, next, payout)
    }
}

impl<S: Payment> Effect<S> {
    pub fn plan(
        image: Hash,
        available: u64,
        next: Option<S>,
        payout: Option<Payout>,
    ) -> Option<Self> {
        let remaining = available.checked_sub(payout.map_or(0, |p| p.sats))?;
        if next.is_some() != (remaining > 0) || payout.is_some_and(|p| p.sats == 0) {
            return None;
        }
        let mut outputs = Vec::new();
        if let Some(state) = &next {
            outputs.push(Coin {
                sats: remaining,
                script: lock(image, state.root()),
            });
        }
        if let Some(p) = payout {
            outputs.push(Coin {
                sats: p.sats,
                script: p2mr(p.root),
            });
        }
        Some(Effect { next, outputs })
    }
}

/// One state input per application transition. The node separately validates
/// the optional depositor's P2MR signature. No signing key enters the prover.
#[derive(BorshSerialize, BorshDeserialize)]
pub struct Request<S: Payment> {
    pub ctx: Context,
    pub state: S,
    pub secrets: S::Secrets,
}

impl<S: Payment> Request<S> {
    pub fn check(&self) -> Option<()> {
        let ctx = &self.ctx;
        let (current, funding) = match ctx.inputs.as_slice() {
            [current] => (current, None),
            [deposit, current]
                if deposit.state.is_none()
                    && deposit.previous.script.len() == 34
                    && deposit.previous.script.starts_with(&[0x52, 32]) =>
            {
                (current, Some(deposit.previous.sats))
            }
            _ => return None,
        };
        if current.state != Some(self.state.root()) {
            return None;
        }
        let event = borsh::from_slice::<S::Event>(&ctx.data).ok()?;
        let balance = current.previous.sats;
        let fee = ctx
            .outputs
            .iter()
            .try_fold(balance.checked_add(funding.unwrap_or(0))?, |sum, coin| {
                sum.checked_sub(coin.sats)
            })?;
        let plan = self.state.plan(ctx.image, balance, funding, fee, &event)?;
        (ctx.outputs == plan.outputs && self.state.authorize(&event, &self.secrets, balance, fee))
            .then_some(())
    }
}

pub(crate) fn note_sum(deliveries: &[Delivery], notes: &[Note]) -> Option<u64> {
    if notes.len() != deliveries.len() {
        return None;
    }
    deliveries.iter().zip(notes).try_fold(0u64, |sum, (d, n)| {
        if d.commitment != n.commitment() || n.value == 0 {
            return None;
        }
        sum.checked_add(n.value)
    })
}
