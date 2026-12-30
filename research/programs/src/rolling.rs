//! Public application state shared by the wallet and the composition guest.
//! The old proof authorizes a note spend. Only the live output supplies value.
extern crate alloc;
use alloc::vec::Vec;
use borsh::{BorshDeserialize, BorshSerialize};
use glyphteck_binding::{Coin, Context, Hash, hash, lock};
use glyphteck_payments::{
    Payment,
    pool::{Event, Pool, Secrets},
};

#[path = "anchors.rs"]
pub mod anchors;

#[derive(Clone, Copy, BorshSerialize, BorshDeserialize)]
pub struct Anchor {
    pub root: Hash,
    pub balance: u64,
}

impl Anchor {
    pub fn id(&self, image: Hash) -> Hash {
        hash(
            b"independent-notes/open/v1\0",
            &(image, self.root, self.balance),
        )
    }
}

/// The live balance and roots of the complete subtrees commit to every
/// authorization point on the selected chain, including the latest one.
#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct State {
    pub image: Hash,
    pub fee: u64,
    pub deposit_fee: u64,
    pub tip: Anchor,
    pub history: anchors::Frontier,
}

impl State {
    pub fn root(&self) -> Hash {
        hash(b"independent-notes/rolling/v2\0", self)
    }

    fn current(&self) -> Option<&Anchor> {
        (self.fee > 0 && self.deposit_fee > 0 && self.history.valid()).then_some(&self.tip)
    }

    /// Advance the current dictionary, never a historical successor.
    /// A deposit pays its own fee and can return only its own change.
    pub fn advance(&self, paths: &Pool, credit: Option<u64>, event: &Event) -> Option<Transition> {
        let tip = self.current()?;
        if paths.root() != tip.root {
            return None;
        }
        let fee = if credit.is_some() {
            self.deposit_fee
        } else {
            self.fee
        };
        let effect = paths.plan(self.image, tip.balance, credit, fee, event)?;
        let state = if let Some(pool) = &effect.next {
            let mut state = self.clone();
            state.tip = Anchor {
                root: pool.root(),
                balance: effect.outputs.first()?.sats,
            };
            state.history.append(state.tip.id(state.image))?;
            Some(state)
        } else {
            None
        };
        Some(Transition {
            state,
            #[cfg(not(target_os = "zkvm"))]
            pool: effect.next,
            outputs: effect.outputs,
        })
    }
}

pub struct Transition {
    pub state: Option<State>,
    #[cfg(not(target_os = "zkvm"))]
    pub pool: Option<Pool>,
    outputs: Vec<Coin>,
}

impl Transition {
    pub fn outputs(mut self, image: Hash) -> Option<Vec<Coin>> {
        if let Some(state) = &self.state {
            self.outputs.first_mut()?.script = lock(image, state.root());
        }
        Some(self.outputs)
    }
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Authorization {
    pub spend: Context,
    pub path: anchors::Path,
}

/// The current owner can prove a note directly. A recipient instead
/// supplies the sender's already verified historical authorization.
#[derive(BorshSerialize, BorshDeserialize)]
pub enum Evidence {
    Direct(Secrets),
    Certified(Authorization),
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Request {
    pub spend: Context,
    pub evidence: Evidence,
    pub state: State,
    pub paths: Pool,
}

pub enum Approval {
    /// Either an external deposit signed under P2MR or a private note
    /// opening verified against the current pool by this very guest.
    Direct,
    /// The guest must verify exactly this private payment receipt.
    Compose(Hash, Vec<u8>),
}

impl Request {
    fn canonical(ctx: &Context) -> bool {
        ctx.version == 2
            && ctx.lock_time == 0
            && ctx
                .inputs
                .iter()
                .all(|i| i.script_sig.is_empty() && i.sequence == u32::MAX)
    }

    /// One proof coin, optionally preceded by a signed personal deposit.
    /// Every note spend needs either the openings or their certified proof.
    pub fn check(&self) -> Option<Approval> {
        let spend = &self.spend;
        let state = &self.state;
        let event: Event = borsh::from_slice(&spend.data).ok()?;
        let (live, funding, approval) = match (&event, spend.inputs.as_slice(), &self.evidence) {
            (Event::Deposit(_), [source, live], Evidence::Direct(Secrets::Deposit))
                if source.state.is_none()
                    && source.previous.script.len() == 34
                    && source.previous.script.starts_with(&[0x52, 32]) =>
            {
                (live, Some(source.previous.sats), Approval::Direct)
            }
            (Event::Spend { .. }, [live], Evidence::Direct(secrets @ Secrets::Spend { .. }))
                if self
                    .paths
                    .authorize(&event, secrets, state.current()?.balance, state.fee) =>
            {
                (live, None, Approval::Direct)
            }
            (Event::Spend { .. }, [live], Evidence::Certified(auth)) => {
                (live, None, self.approval(auth)?)
            }
            _ => return None,
        };
        if !Self::canonical(spend)
            || live.vout != 0
            || live.state != Some(state.root())
            || live.previous.sats != state.current()?.balance
            || live.previous.script != lock(spend.image, state.root())
            || spend.outputs
                != state
                    .advance(&self.paths, funding, &event)?
                    .outputs(spend.image)?
        {
            return None;
        }
        Some(approval)
    }

    fn approval(&self, proof: &Authorization) -> Option<Approval> {
        let auth = &proof.spend;
        let state = &self.state;
        let [old] = auth.inputs.as_slice() else {
            return None;
        };
        if !Self::canonical(auth)
            || auth.image != state.image
            || auth.data != self.spend.data
            || old.vout != 0
        {
            return None;
        }
        let anchor = Anchor {
            root: old.state?,
            balance: old.previous.sats,
        };
        if old.txid != anchor.id(state.image)
            || !state.history.contains(old.txid, &proof.path)
            || old.previous.script != lock(state.image, anchor.root)
        {
            return None;
        }
        let fee = auth
            .outputs
            .iter()
            .try_fold(anchor.balance, |n, out| n.checked_sub(out.sats))?;
        if fee != state.fee {
            return None;
        }
        Some(Approval::Compose(state.image, auth.journal()))
    }
}
