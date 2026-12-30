//! The node exports one public transition at a time. The receiving side
//! verifies the same signatures, proof, balance and successor as a full
//! reader. It never needs a copy of the entire commitment dictionary.
use super::{funding, settlement::Live, *};
use crate::{
    p2mr,
    participant::{collected, collection},
};
use glyphteck_delivery::recovery::Backup;
use glyphteck_regtest::RegtestNode as Node;

mod checkpoint;

/// The same public inputs for all observers. A snapshot of a balance or
/// a sender's claim about a delivery is never an input to this reader.
#[derive(Clone, Copy)]
pub enum Record<'a> {
    Opening {
        source: &'a Coin,
        tx: &'a Transaction,
    },
    Transition {
        extra: Option<&'a Coin>,
        tx: &'a Transaction,
        paths: &'a Pool,
    },
}

/// Confirmed payout found during a verified scan. It can already have
/// been spent. Only the node's current UTXO set answers that question.
pub struct Withdrawal {
    coin: Coin,
    label: Hash,
}

impl Withdrawal {
    pub fn coin(&self) -> &Coin {
        &self.coin
    }

    /// Spend only to a fresh personal script for this exact output.
    /// No channel signer, retained authorization or new proof is required.
    pub fn sweep(&self, node: &Node, saved: &Backup) -> Result<Transaction> {
        let tip = node.tip()?;
        ensure!(node.unspent_at(&self.coin, tip.1)?, "missing payout");
        let owner = Wallet::recover(saved)?;
        let key = owner.payout(self.label)?;
        ensure!(
            self.coin.output.script_pubkey.as_bytes() == glyphteck_payments::p2mr(key.root()),
            "different payout owner"
        );
        let mut tx = collection(
            self.coin.point,
            owner.payout(collected(&self.coin))?.root(),
            self.coin.sats(),
        )?;
        let spent = std::slice::from_ref(&self.coin.output);
        key.sign(&mut tx, spent)?;
        p2mr::verify_owner(&tx, spent)?;
        ensure!(node.tip()? == tip, "changed payout branch");
        Ok(tx)
    }
}

/// Only the witness represents unspent shielded value. Withdrawal
/// history is separate, including any outputs subsequently collected.
pub struct Recovered {
    /// A closed pool has no root or live witness, even when the owner
    /// still controls an unspent payout.
    pub witness: Option<WalletWitness>,
    pub withdrawals: Vec<Withdrawal>,
}

impl Recovered {
    pub fn sats(&self) -> Result<u64> {
        self.witness.as_ref().map_or(Ok(0), WalletWitness::sats)
    }

    pub fn notes(&self) -> usize {
        self.witness.as_ref().map_or(0, WalletWitness::notes)
    }

    fn open(wallet: &Wallet, live: &Live, opening: &funding::Opening) -> Result<Self> {
        let view = WalletWitness::restore(
            wallet,
            live.book.tip().pool()?,
            &[opening.credit.delivery()],
        )?;
        Ok(Self {
            witness: Some(view),
            withdrawals: vec![],
        })
    }

    fn follow(
        mut self,
        wallet: &Wallet,
        parent: Hash,
        live: &Live,
        tx: &Transaction,
        applied: &Applied,
    ) -> Result<Self> {
        let view = self.witness.take().context("update after pool closure")?;
        ensure!(applied.after == live.book.tip().id, "wrong wallet successor");
        if let Event::Spend {
            nullifiers,
            payout: Some(payout),
            ..
        } = &applied.changes[0].event
            && view.spends_any(nullifiers)
            && wallet.payout(nullifiers[0])?.root() == payout.root
        {
            self.withdrawals.push(Withdrawal {
                coin: live.withdrawal(tx)?,
                label: nullifiers[0],
            });
        }
        self.witness = applied.follow(parent, wallet, &view)?;
        Ok(self)
    }

    fn check(&self, live: &Live) -> Result<()> {
        if let Some(view) = &self.witness {
            // The confirmed successor already commits the full dictionary.
            // Compare against that root without hashing the whole tree again.
            ensure!(
                live.active().is_some() && live.book.state()?.tip.root == view.root(),
                "wrong wallet root"
            );
        } else {
            ensure!(live.active().is_none(), "lost live witness");
        }
        Ok(())
    }

    fn finish(self, endpoint: &Coin, expected: &Coin) -> Result<Self> {
        ensure!(endpoint == expected, "different or incomplete branch");
        Ok(self)
    }
}

/// Rebuild locally from the original note backup. Do not show a balance
/// or allow a spend before finish checks the independently selected coin.
pub struct WalletScan {
    wallet: Wallet,
    current: Option<(Live, Recovered)>,
}

impl WalletScan {
    pub fn new(saved: &Backup) -> Result<Self> {
        Ok(Self {
            wallet: Wallet::recover(saved)?,
            current: None,
        })
    }

    /// Each event must spend the exact predecessor. A failed update drops
    /// the partial scan. Restart at the opening on error or reorganization.
    pub fn push(&mut self, item: Record<'_>) -> Result<()> {
        let (mut live, recovered) = match (self.current.take(), item) {
            (None, Record::Opening { source, tx }) => {
                let (live, opening) = funding::initial(source, tx)?;
                let recovered = Recovered::open(&self.wallet, &live, &opening)?;
                (live, recovered)
            }
            (Some((mut live, recovered)), Record::Transition { tx, extra, paths }) => {
                let view = recovered
                    .witness
                    .as_ref()
                    .context("update after pool closure")?;
                let before = live.book.tip();
                ensure!(
                    before.pool()?.root() == paths.root() && view.root() == paths.root(),
                    "wrong update witness"
                );
                let parent = before.id;
                // The full and pruned readers use the same transaction
                // verifier. Only the public paths it can see differ.
                live.book.head.pool = Some(paths.clone());
                let applied = live.confirm(tx, extra)?;
                let recovered = recovered.follow(&self.wallet, parent, &live, tx, &applied)?;
                (live, recovered)
            }
            _ => anyhow::bail!("missing or repeated opening"),
        };
        if recovered.witness.is_some() {
            let pruned = live.book.tip().pool()?.paths(Vec::new());
            ensure!(pruned.root() == live.book.state()?.tip.root, "wrong pruned root");
            live.book.head.pool = Some(pruned);
            live.book
                .head
                .state
                .as_mut()
                .context("pool closed")?
                .history
                .prune();
        }
        recovered.check(&live)?;
        live.book.undo = None;
        self.current = Some((live, recovered));
        Ok(())
    }

    /// Select output zero of the latest pool transaction independently
    /// from a validated chain, even after a terminal payout. The proofs
    /// cannot tell a wallet whether a branch is current or an update missing.
    pub fn finish(self, expected: &Coin) -> Result<Recovered> {
        let (live, view) = self.current.context("no verified payments")?;
        view.finish(&live.endpoint, expected)
    }
}

/// Produce the same records for every wallet, without receiving a key,
/// viewing credential, commitment of interest or private note. The node
/// must have validated the selected checkpoint. A remote service must
/// never supply both the only checkpoint and the records for it.
pub fn visit(
    node: &Node,
    checkpoint: (u32, bitcoin::BlockHash),
    mut inspect: impl FnMut(Record<'_>) -> Result<()>,
) -> Result<Coin> {
    on_branch(node, checkpoint, |height| {
        let history = funding::read(node, height, |step| inspect(step.record()))?;
        Ok(history.live.endpoint)
    })
}

fn on_branch<T>(
    node: &Node,
    checkpoint: (u32, bitcoin::BlockHash),
    read: impl FnOnce(u32) -> Result<T>,
) -> Result<T> {
    let (height, tip) = checkpoint;
    ensure!(
        node.header(height)?.block_hash() == tip,
        "wrong wallet checkpoint"
    );
    let checked = read(height)?;
    ensure!(
        node.header(height)?.block_hash() == tip,
        "detached wallet checkpoint"
    );
    Ok(checked)
}

/// A local wallet can consume the results of its own transaction verifier.
/// Track its exact predecessor and endpoint independently of the full index.
fn recover(node: &Node, height: u32, saved: &Backup) -> Result<(Live, Recovered)> {
    use funding::Confirmed;
    let wallet = Wallet::recover(saved)?;
    let mut current: Option<(Coin, Hash, Recovered)> = None;
    let history = funding::read(node, height, |step| {
        let (tx, live, recovered) = match (current.take(), step) {
            (
                None,
                Confirmed::Opening {
                    tx, live, opening, ..
                },
            ) => (tx, live, Recovered::open(&wallet, live, opening)?),
            (
                Some((coin, parent, view)),
                Confirmed::Transition {
                    backing,
                    tx,
                    live,
                    applied,
                    ..
                },
            ) => {
                ensure!(&coin == backing, "disconnected successor");
                (tx, live, view.follow(&wallet, parent, live, tx, applied)?)
            }
            _ => anyhow::bail!("missing or repeated opening"),
        };
        recovered.check(live)?;
        current = Some((Coin::at(tx, 0)?, live.book.tip().id, recovered));
        Ok(())
    })?;
    let (endpoint, _, view) = current.context("no verified payments")?;
    let view = view.finish(&endpoint, &history.live.endpoint)?;
    Ok((history.live, view))
}

/// Recover a pool through a caller-selected block. The local
/// regtest harness supplies the validated checkpoint and stream together.
pub fn wallet_at(
    node: &Node,
    checkpoint: (u32, bitcoin::BlockHash),
    saved: &Backup,
) -> Result<Recovered> {
    on_branch(node, checkpoint, |height| {
        let (_, recovered) = recover(node, height, saved)?;
        Ok(recovered)
    })
}

/// The local prover will need the current public index for its update
/// paths. The private reader sees only the same records as any observer.
pub(super) fn for_spend(node: &Node, saved: &Backup) -> Result<(Live, WalletWitness)> {
    let tip = node.tip()?;
    let (live, view) = recover(node, tip.0, saved)?;
    let coin = live.backing()?;
    ensure!(
        node.unspent_at(coin, tip.1)? && node.tip()? == tip,
        "changed live coin"
    );
    Ok((live, view.witness.context("pool closed")?))
}
