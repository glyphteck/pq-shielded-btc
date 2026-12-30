//! A receiving wallet retains its own unspent openings and their paths.
//! The local validating node supplies the same public update to every wallet.
//! A matching root alone never authenticates a ciphertext or selects a chain.
use super::*;
use glyphteck_payments::Payment;
use zeroize::Zeroize;

#[derive(Clone, borsh::BorshSerialize, borsh::BorshDeserialize)]
struct Held {
    position: u64,
    value: u64,
    blind: Hash,
    commitment: Hash,
    marker: Hash,
}

impl Drop for Held {
    fn drop(&mut self) {
        self.blind.zeroize();
        self.value.zeroize();
        self.marker.zeroize();
    }
}

#[derive(Clone)]
pub struct WalletWitness {
    owner: Hash,
    paths: Pool,
    live: Vec<Held>,
}

/// Created by the node only for an already authorized transition. The
/// ciphertexts are authenticated by its verified transaction journal.
pub(crate) struct Update<'a> {
    pub paths: Pool,
    pub event: &'a pool::Event,
    pub balance: u64,
    pub funding: Option<u64>,
    pub fee: u64,
    pub image: Hash,
    pub next: Hash,
}

impl WalletWitness {
    /// Bootstrap from a verified prefix, or just the opening deposit when
    /// following a stream. Never store someone else's encrypted history.
    pub(crate) fn restore(wallet: &Wallet, state: &Pool, history: &[Delivery]) -> Result<Self> {
        let secret = wallet.secret();
        let mut live = Vec::new();
        for input in wallet.scan(state, history)? {
            live.push(Held {
                position: input.position,
                value: input.value,
                blind: input.blind,
                commitment: history[usize::try_from(input.position)?].commitment,
                marker: state.nullifier(*secret, input.position),
            });
        }
        Self::retain(wallet.owner(), state, live)
    }

    fn retain(owner: Hash, state: &Pool, live: Vec<Held>) -> Result<Self> {
        let paths = state.paths(live.iter().map(|n| n.commitment).collect());
        ensure!(
            paths.root() == state.root()
                && live
                    .iter()
                    .all(|n| paths.position(&n.commitment) == Some(n.position)),
            "missing note witness"
        );
        Ok(Self { owner, paths, live })
    }

    pub fn root(&self) -> Hash {
        self.paths.root()
    }

    pub fn notes(&self) -> usize {
        self.live.len()
    }

    pub(crate) fn spends_any(&self, markers: &[Hash]) -> bool {
        self.live.iter().any(|note| markers.contains(&note.marker))
    }

    pub fn sats(&self) -> Result<u64> {
        self.live.iter().try_fold(0u64, |total, n| {
            total.checked_add(n.value).context("note total overflow")
        })
    }

    /// Size of the serialized authenticated paths only, excluding private
    /// openings, keys, node state and any retained rollback checkpoints.
    pub fn path_bytes(&self) -> Result<usize> {
        Ok(borsh::object_length(&self.paths)?)
    }

    /// Only for a private local checkpoint. Do not expose serialization
    /// on the public witness type or retain a history of spent openings.
    pub(crate) fn save(&self, out: &mut Vec<u8>) -> Result<()> {
        borsh::to_writer(out, &(&self.paths, &self.live))?;
        Ok(())
    }

    pub(crate) fn resume(wallet: &Wallet, bytes: &[u8]) -> Result<(Self, Pool)> {
        let (paths, live): (Pool, Vec<Held>) = borsh::from_slice(bytes)?;
        let owner = wallet.owner();
        let secret = wallet.secret();
        let mut last = None;
        for held in &live {
            let note = Note {
                owner,
                value: held.value,
                blind: held.blind,
            };
            ensure!(
                held.value > 0
                    && held.position < paths.positions
                    && last.is_none_or(|p| held.position > p)
                    && note.commitment() == held.commitment
                    && paths.nullifier(*secret, held.position) == held.marker,
                "invalid saved opening"
            );
            last = Some(held.position);
        }
        Ok((Self::retain(owner, &paths, live)?, paths.paths(vec![])))
    }

    pub(crate) fn check_owner(&self, wallet: &Wallet) -> Result<()> {
        ensure!(wallet.owner() == self.owner, "different wallet");
        Ok(())
    }

    pub(crate) fn advance(&self, wallet: &Wallet, update: Update<'_>) -> Result<Self> {
        self.check_owner(wallet)?;
        let prior = self
            .paths
            .with_paths(&update.paths)
            .context("missing or stale update")?;
        let next = prior
            .plan(
                update.image,
                update.balance,
                update.funding,
                update.fee,
                update.event,
            )
            .and_then(|effect| effect.next)
            .context("incomplete update paths or closed pool")?;
        ensure!(next.root() == update.next, "unexpected successor");
        let mut live = self.live.clone();
        let view = wallet.incoming_view();
        let secret = wallet.secret();
        let mut receive = |d: &Delivery| -> Result<()> {
            let position = next.position(&d.commitment).context("unindexed delivery")?;
            if let Some(opening) = view.open(d)?
                && opening.value != 0
            {
                live.push(Held {
                    position,
                    value: opening.value,
                    blind: opening.blinding,
                    commitment: d.commitment,
                    marker: next.nullifier(*secret, position),
                });
            }
            Ok(())
        };
        match update.event {
            pool::Event::Deposit(d) => receive(&d.delivery())?,
            pool::Event::Spend {
                notes, nullifiers, ..
            } => {
                for note in notes {
                    receive(note)?;
                }
                live.retain(|n| !nullifiers.contains(&n.marker));
            }
        }
        Self::retain(self.owner, &next, live)
    }

    pub(crate) fn inputs(&self, wallet: &Wallet) -> Result<Vec<Opening>> {
        self.check_owner(wallet)?;
        Ok(self
            .live
            .iter()
            .map(|n| Opening {
                position: n.position,
                value: n.value,
                blind: n.blind,
            })
            .collect())
    }

    /// Spend selection uses only private openings and retained paths.
    /// The caller can then ask its local validator for public update paths.
    pub(crate) fn spend(
        &self,
        wallet: &Wallet,
        recipients: Vec<(Address, u64)>,
        withdrawal: Option<u64>,
        fee: u64,
    ) -> Result<(pool::Event, pool::Secrets)> {
        wallet.spend(
            &self.paths,
            self.inputs(wallet)?,
            recipients,
            withdrawal,
            fee,
        )
    }

    /// Expand just the new commitments and the spent markers. A remote
    /// provider would learn these keys, so obtain them from a local node.
    pub(crate) fn prepare(&self, update_paths: &Pool) -> Result<Pool> {
        self.paths
            .with_paths(update_paths)
            .context("wrong payment anchor")
    }
}
