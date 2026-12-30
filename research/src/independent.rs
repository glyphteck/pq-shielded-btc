//! The holder can update the current output directly or issue a private
//! proof for later attachment by a recipient. The two proofs use
//! different journals. Never broadcast the private certificate.
use crate::{
    WalletWitness,
    chain::{Locked, PROOF_FEE, state_fee},
    program::{Images, Program},
    wallet::{Wallet, witness::Update},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid, hashes::Hash as _};
use glyphteck_binding::{Hash, hash, lock};
use glyphteck_payments::{
    Payment, Payout,
    pool::{Event, Pool, Secrets},
};
use glyphteck_regtest::Coin;

mod funding;
mod plan;
pub use plan::{Budget, Credit, Debit, quote};
mod receipt;
mod recording;
#[path = "../programs/src/rolling.rs"]
mod rolling;
mod settlement;
mod stream;
pub use stream::{Record, Recovered, WalletScan, Withdrawal, visit, wallet_at};
mod trial;
pub(crate) use trial::Task;
pub use trial::{create, replay};

/// Keep the current public dictionary and one undo entry. Historical
/// anchor paths come from the local index. Only the peaks are committed.
struct Checkpoint {
    id: Hash,
    balance: u64,
    pool: Option<Pool>,
    payouts: Vec<Payout>,
    state: Option<rolling::State>,
}

impl Checkpoint {
    fn pool(&self) -> Result<&Pool> {
        self.pool.as_ref().context("closed pool")
    }

    fn locked(&self, image: Hash, state: Pool) -> Result<Locked<Pool>> {
        let anchor = &self.state.as_ref().context("closed pool")?.tip;
        ensure!(state.root() == anchor.root, "wrong witness root");
        Ok(Locked {
            image,
            state,
            coin: anchor.reference(image),
        })
    }
}

impl rolling::Anchor {
    fn reference(&self, image: Hash) -> Coin {
        Coin {
            point: OutPoint::new(Txid::from_byte_array(self.id(image)), 0),
            output: TxOut {
                script_pubkey: ScriptBuf::from_bytes(lock(image, self.root)),
                value: Amount::from_sat(self.balance),
            },
        }
    }
}

struct Book {
    image: Hash,
    head: Checkpoint,
    undo: Option<Checkpoint>,
}

/// A wallet only needs the pre-state paths for its notes and the public
/// update keys. Neither the secret nor an opening appears in a certificate.
struct Draft {
    position: u64,
    anchor: Locked<Pool>,
    action: (Event, Secrets),
}

/// The position tells the recipient which local inclusion path to
/// reconstruct. The proof and the current frontier check the actual ID.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Certificate {
    position: u64,
    tx: Transaction,
}

impl Draft {
    fn prove(self, program: &Program) -> Result<Certificate> {
        Ok(Certificate {
            position: self.position,
            tx: self.anchor.construct(program, self.action, None)?,
        })
    }
}

// This private type can only enter the book through the pinned verifier.
struct Authorized {
    position: u64,
    anchor: Hash,
    event: Event,
    authorization: glyphteck_binding::Context,
}

struct Step {
    paths: Pool,
    event: Event,
    balance: u64,
    funding: Option<u64>,
    next: Option<Hash>,
}

/// The same ordered public data advances every client. It contains neither
/// spend secrets nor the list of notes a wallet is following.
struct Applied {
    before: Hash,
    after: Hash,
    changes: Vec<Step>,
    image: Hash,
}

impl Applied {
    fn follow(
        &self,
        parent: Hash,
        wallet: &Wallet,
        witness: &WalletWitness,
    ) -> Result<Option<WalletWitness>> {
        ensure!(parent == self.before, "wrong wallet checkpoint");
        witness.check_owner(wallet)?;
        let mut view = witness.clone();
        for change in &self.changes {
            ensure!(view.root() == change.paths.root(), "missing wallet update");
            let Some(next) = change.next else {
                return Ok(None);
            };
            view = view.advance(
                wallet,
                Update {
                    paths: change.paths.clone(),
                    event: &change.event,
                    balance: change.balance,
                    funding: change.funding,
                    fee: state_fee(change.funding.is_some()),
                    image: self.image,
                    next,
                },
            )?;
        }
        Ok(Some(view))
    }
}

impl Book {
    fn new(pool: Pool, balance: u64) -> Result<Self> {
        ensure!(balance > 0 && balance <= Amount::MAX_MONEY.to_sat());
        let image = Images::pinned()?.pool;
        let first = rolling::Anchor {
            root: pool.root(),
            balance,
        };
        let state = rolling::State {
            image,
            fee: PROOF_FEE,
            deposit_fee: state_fee(true),
            tip: first,
            history: rolling::anchors::Frontier::first(first.id(image)),
        };
        Ok(Self {
            image,
            head: Checkpoint {
                id: first.id(image),
                balance,
                pool: Some(pool),
                payouts: vec![],
                state: Some(state),
            },
            undo: None,
        })
    }

    fn state(&self) -> Result<&rolling::State> {
        self.head.state.as_ref().context("closed pool")
    }

    fn tip(&self) -> &Checkpoint {
        &self.head
    }

    fn anchor(&self, position: u64, id: Hash) -> Result<rolling::anchors::Path> {
        let log = &self.state()?.history;
        let path = log.path(position).context("missing anchor path")?;
        ensure!(log.contains(id, &path), "anchor is not on this branch");
        Ok(path)
    }

    fn draft(&self, witness: &WalletWitness, action: (Event, Secrets)) -> Result<Draft> {
        let head = self.tip();
        let paths = head.pool()?.update_paths(&action.0);
        let state = witness.prepare(&paths)?;
        ensure!(
            state.authorize(&action.0, &action.1, head.balance, PROOF_FEE),
            "invalid note authorization"
        );
        Ok(Draft {
            position: self.state()?.history.latest().context("empty anchor log")?,
            anchor: head.locked(self.image, state)?,
            action,
        })
    }

    fn verify(&self, certificate: &Certificate) -> Result<Authorized> {
        let tx = &certificate.tx;
        let [input] = tx.input.as_slice() else {
            anyhow::bail!("expected one anchor")
        };
        let id = input.previous_output.txid.to_byte_array();
        self.anchor(certificate.position, id)?;
        let w = &input.witness;
        ensure!(
            w.len() == 4 && w[0] == self.image,
            "unrecognized certificate"
        );
        // The virtual input commits to exactly the sum of the outputs
        // plus the agreed fee. Verify it against the accepted anchor ID.
        let balance = tx
            .output
            .iter()
            .try_fold(PROOF_FEE, |sum, o| sum.checked_add(o.value.to_sat()))
            .context("authorization overflow")?;
        let anchor = rolling::Anchor {
            root: w[1].try_into()?,
            balance,
        };
        ensure!(
            anchor.id(self.image) == id,
            "wrong authorization root or balance"
        );
        let reference = anchor.reference(self.image);
        let template = glyphteck_regtest::spending(reference.point, tx.output.clone());
        ensure!(
            tx.compute_txid() == template.compute_txid(),
            "wrong anchor template"
        );
        // The pinned inner guest proves the entire historical successor.
        // The current transition independently checks every changed key.
        glyphteck_prover::verify_transaction(tx, std::slice::from_ref(&reference.output))?;
        let event: Event = borsh::from_slice(&w[2])?;
        ensure!(matches!(event, Event::Spend { .. }), "expected a spend");
        let authorization = glyphteck_binding::Context::from_spend(
            tx,
            std::slice::from_ref(&reference.output),
            self.image,
            &w[1],
            &w[2],
        )
        .context("missing note authorization context")?;
        Ok(Authorized {
            position: certificate.position,
            anchor: id,
            event,
            authorization,
        })
    }

    /// Preview an unconfirmed authorization without replacing the live
    /// checkpoint or consuming the undo record for the last confirmed spend.
    fn preview(&self, certificate: &Certificate) -> Result<(Checkpoint, Applied)> {
        let checked = self.verify(certificate)?;
        self.transition(vec![(checked.event, None)])
    }

    #[cfg(test)]
    fn commit(&mut self, checked: Vec<Authorized>) -> Result<Applied> {
        for op in &checked {
            self.anchor(op.position, op.anchor)?;
        }
        self.apply(checked.into_iter().map(|a| (a.event, None)).collect())
    }

    /// Use only after local certificate verification or after the node
    /// has validated the exact rolling guest and its live transaction.
    fn apply(&mut self, events: Vec<(Event, Option<u64>)>) -> Result<Applied> {
        let (next, applied) = self.transition(events)?;
        self.undo = Some(std::mem::replace(&mut self.head, next));
        Ok(applied)
    }

    fn transition(&self, events: Vec<(Event, Option<u64>)>) -> Result<(Checkpoint, Applied)> {
        ensure!(!events.is_empty(), "empty note block");
        let head = self.tip();
        let before = head.id;
        let mut pool = head.pool.clone();
        let mut state = self.state()?.clone();
        let mut balance = head.balance;
        let mut payouts = vec![];
        let mut changes = vec![];
        for (event, funding) in events {
            let current = pool.as_ref().context("spend after closure")?;
            let transition = state
                .advance(current, funding, &event)
                .context("spent note, duplicate output or insufficient backing")?;
            if let Event::Spend {
                payout: Some(payout),
                ..
            } = &event
            {
                payouts.push(*payout);
            }
            changes.push(Step {
                paths: current.update_paths(&event),
                event,
                balance,
                funding,
                next: transition.pool.as_ref().map(Payment::root),
            });
            pool = transition.pool;
            if let Some(successor) = transition.state {
                balance = successor.tip.balance;
                state = successor;
            } else {
                balance = 0;
            }
        }
        let after = match &pool {
            Some(p) => rolling::Anchor {
                root: p.root(),
                balance,
            }
            .id(self.image),
            None => hash(b"independent-notes/closed/v1\0", &(before, &payouts)),
        };
        let next = Checkpoint {
            id: after,
            balance,
            state: pool.is_some().then_some(state),
            pool,
            payouts,
        };
        Ok((
            next,
            Applied {
                before,
                after,
                changes,
                image: self.image,
            },
        ))
    }

    /// Disconnect exactly this tip, including its markers, payout intents,
    /// credit balance and anchor. Deeper history requires prefix replay.
    fn disconnect(&mut self, expected: Hash) -> Result<()> {
        ensure!(self.tip().id == expected, "wrong rollback tip");
        self.head = self
            .undo
            .take()
            .context("replay required for older checkpoint")?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/rounds/independent.rs"]
mod tests;
