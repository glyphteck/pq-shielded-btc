//! Permissionless deposits. The first holder opens the rolling pool
//! with a personal coin. Later owners supply a signed input and prove
//! the public credit transition. No other holder signs either spend.
use super::settlement::Live;
use super::*;
use crate::{chain::owner_fee, funded, p2mr, program::Programs};
use bitcoin::script::PushBytesBuf;
use borsh::{BorshDeserialize, BorshSerialize};
use glyphteck_delivery::{local::encode, recovery::Backup};
use glyphteck_payments::{p2mr as personal, pool::Deposit};
use glyphteck_regtest::{Engine, RegtestNode as Node, read_data, spending};

#[derive(BorshSerialize, BorshDeserialize)]
pub(super) struct Opening {
    pub credit: Deposit,
}

pub(super) fn at(node: &Node, height: u32) -> Result<Transaction> {
    let block = node.block(height)?;
    let [_, payment] = block.txdata.as_slice() else {
        anyhow::bail!("expected one payment")
    };
    Ok(payment.clone())
}

fn active(node: &Node, through: u32) -> Result<impl Iterator<Item = u32>> {
    Ok((1..=through)
        .zip(node.transaction_counts(through)?)
        .filter_map(|(height, count)| (count > 1).then_some(height)))
}

pub(super) fn entry_key() -> Hash {
    hash(b"independent-notes/source/v1\0", &())
}

impl Opening {
    /// The first credit and change are funded by this exact P2MR input.
    /// All subsequent anchor commitments and fee schedules descend from it.
    pub(super) fn build(&self, source: &Coin, image: Hash) -> Result<(Book, Transaction)> {
        ensure!(bdk_wallet::p2mr::is_p2mr(&source.output.script_pubkey));
        let credit = &self.credit;
        let (pool, change) = Pool::open(
            source.point.txid.to_byte_array(),
            source.point.vout,
            credit.value,
            credit,
        )
        .context("invalid first credit")?;
        ensure!(change.is_none());
        let book = Book::new(pool, credit.value)?;
        let change_script = ScriptBuf::from_bytes(personal(credit.change_root));
        ensure!(
            source.output.script_pubkey != change_script,
            "reused personal address"
        );
        let mut tx = spending(
            source.point,
            vec![
                TxOut {
                    value: Amount::from_sat(credit.value),
                    script_pubkey: ScriptBuf::from_bytes(lock(image, book.state()?.root())),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: change_script,
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new_op_return(PushBytesBuf::try_from(
                        borsh::to_vec(self)?,
                    )?),
                },
            ],
        );
        let change = source
            .sats()
            .checked_sub(credit.value)
            .and_then(|n| n.checked_sub(owner_fee(&tx)))
            .context("unfunded credit")?;
        tx.output[1].value = Amount::from_sat(change);
        for out in &tx.output[..2] {
            ensure!(
                out.value >= out.script_pubkey.minimal_non_dust(),
                "opening output below dust"
            );
        }
        Ok((book, tx))
    }
}

pub(super) fn join(
    saved: &Backup,
    owner: &Wallet,
    blocks: Vec<String>,
    source: Coin,
    sats: u64,
) -> Result<Transaction> {
    let node = Node::import(Engine::Proof, &blocks)?;
    drop(blocks);
    let image = Images::pinned()?.rolling;
    let key = owner.payout(entry_key())?;
    ensure!(
        node.unspent(&source)? && source.output.script_pubkey.as_bytes() == personal(key.root()),
        "wrong funding coin"
    );
    let pool = if active(&node, node.height()?)?.next().is_some() {
        let history = read(&node, node.height()?, |_| Ok(()))?;
        ensure!(
            node.unspent(history.live.backing()?)?,
            "unexpected deposit terms"
        );
        Some(history.live)
    } else {
        None
    };
    node.stop()?;
    funded::check_deposit(sats, pool.is_none())?;
    let prior = pool.as_ref().map(Live::backing).transpose()?;
    let identity = encode(&(image, &source, sats, prior))?;
    saved.reopen()?.remember("deposit", &identity, || {
        let credit = owner.deposit(sats)?;
        match pool {
            None => {
                let opening = Opening { credit };
                let (_, mut tx) = opening.build(&source, image)?;
                key.sign(&mut tx, &[source.output])?;
                Ok(tx)
            }
            Some(live) => live.deposit(&source, credit, key, &Programs::pinned()?.rolling),
        }
    })
}

pub(super) struct History {
    pub live: Live,
    pub deposits: u64,
    pub deposited: u64,
    pub updates: u64,
    pub withdrawals: Vec<(u32, Coin)>,
    pub unrelated: usize,
    pub proof_bytes: usize,
    pub vbytes: usize,
    pub fees: u64,
}

/// Authenticate the same opening for the validator and every wallet.
pub(super) fn initial(source: &Coin, tx: &Transaction) -> Result<(Live, Opening)> {
    let image = Images::pinned()?.rolling;
    let opening: Opening = borsh::from_slice(read_data(tx)?)?;
    let (book, expected) = opening.build(source, image)?;
    ensure!(
        tx.compute_txid() == expected.compute_txid(),
        "wrong opening"
    );
    p2mr::verify_owner(tx, std::slice::from_ref(&source.output))?;
    ensure!(owner_fee(tx) == tx.vsize() as u64 * crate::chain::RATE);
    Ok((Live::open(book, tx, image)?, opening))
}

/// A short-lived borrow of the exact transaction and its checked result.
/// Only the public record crosses the boundary to an independent scanner.
pub(super) enum Confirmed<'a> {
    Opening {
        source: &'a Coin,
        tx: &'a Transaction,
        live: &'a Live,
        opening: &'a Opening,
    },
    Transition {
        backing: &'a Coin,
        extra: Option<&'a Coin>,
        tx: &'a Transaction,
        live: &'a Live,
        applied: &'a Applied,
    },
}

impl<'a> Confirmed<'a> {
    pub(super) fn record(self) -> Record<'a> {
        match self {
            Self::Opening { source, tx, .. } => Record::Opening { source, tx },
            Self::Transition {
                extra, tx, applied, ..
            } => Record::Transition {
                extra,
                tx,
                paths: &applied.changes[0].paths,
            },
        }
    }
}

/// Follow the selected prefix. Emit each step only after local verification.
pub(super) fn read(
    node: &Node,
    through: u32,
    mut emit: impl FnMut(Confirmed<'_>) -> Result<()>,
) -> Result<History> {
    ensure!(through <= node.height()?, "invalid prefix");
    let mut heights = active(node, through)?;
    let first = heights.next().context("no funded pool")?;
    let tx = at(node, first)?;
    let sources = node.spent_inputs(&tx, node.header(first)?.block_hash())?;
    let [source] = sources.as_slice() else {
        anyhow::bail!("expected one opening input")
    };
    let (live, opening) = initial(source, &tx)?;
    emit(Confirmed::Opening {
        source,
        tx: &tx,
        live: &live,
        opening: &opening,
    })?;
    let mut history = History {
        live,
        deposits: 1,
        deposited: opening.credit.value,
        updates: 0,
        withdrawals: Vec::new(),
        unrelated: 0,
        proof_bytes: 0,
        vbytes: tx.vsize(),
        fees: owner_fee(&tx),
    };
    // The disposable recording has one opening. From that point on,
    // follow the actual outpoint, including successive spends in one
    // block. Empty blocks and unrelated transactions never age an offer.
    for h in heights {
        let block = node.block(h)?;
        for tx in block.txdata.iter().skip(1) {
            if !history.live.active().is_some_and(|coin| {
                tx.input
                    .iter()
                    .any(|input| input.previous_output == coin.point)
            }) {
                history.unrelated += 1;
                continue;
            }
            let inputs = node.spent_inputs(tx, block.block_hash())?;
            let (extra, backing) = match inputs.as_slice() {
                [live] => (None, live),
                [extra, live] => (Some(extra), live),
                _ => anyhow::bail!("unexpected rolling inputs"),
            };
            ensure!(history.live.backing()? == backing, "disconnected successor");
            let applied = history.live.confirm(tx, extra)?;
            emit(Confirmed::Transition {
                backing,
                extra,
                tx,
                live: &history.live,
                applied: &applied,
            })?;
            match &applied.changes[0].event {
                Event::Deposit(d) => {
                    history.deposits += 1;
                    history.deposited = history
                        .deposited
                        .checked_add(d.value)
                        .context("deposit total")?;
                }
                Event::Spend { payout, .. } => {
                    history.updates += 1;
                    if payout.is_some() {
                        history.withdrawals.push((h, history.live.withdrawal(tx)?));
                    }
                }
            }
            history.proof_bytes += tx.input.last().context("missing proof")?.witness[3].len();
            history.vbytes += tx.vsize();
            history.fees += state_fee(extra.is_some());
        }
    }
    Ok(history)
}
