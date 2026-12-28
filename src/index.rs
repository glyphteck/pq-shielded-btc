//! Reorg-aware block index and compact payment receipts for stock Bitcoin.
//!
//! The indexer gets whole blocks. Clients check the selected transactions,
//! their actual witnesses and the complete payment statement against a tip
//! obtained independently from Bitcoin Core. An indexer can omit a payment.
//! Inclusion never proves that a wallet has no other incoming payments.
use crate::{
    chain::Opening,
    clearing::Transcript,
    inclusion::Included,
    ledger::Ledger,
    plan::Terms,
    pqsb::{LockSet, Purpose, verify_inputs},
    settlement::{self, backing, check_parents, distribution},
    witness::{self, WitnessPlan},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Block, BlockHash, Network, Transaction, Txid, Wtxid,
    block::Header,
    blockdata::constants::genesis_block,
    consensus::{deserialize, encode::serialize_hex},
};
use glyphteck_regtest::Coin;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub mod discovery;

#[cfg(test)]
#[path = "../tests/rounds/index.rs"]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub height: u32,
    pub hash: BlockHash,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    header: String,
    included: Option<Included>,
}

impl Entry {
    fn header(&self) -> Result<Header> {
        ensure!(self.header.len() == 160, "unexpected header size");
        Ok(deserialize(&hex::decode(&self.header)?)?)
    }
}

/// A portable interval of headers, relevant transactions and inclusion paths.
/// No wallet, address query, viewing key or trusted balance is part of it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Index {
    network: Network,
    before: Checkpoint,
    watch: BTreeSet<Txid>,
    blocks: Vec<Entry>,
}

impl Index {
    pub fn new(
        network: Network,
        before: Checkpoint,
        watch: impl IntoIterator<Item = Txid>,
    ) -> Result<Self> {
        ensure!(
            matches!(network, Network::Regtest | Network::Signet),
            "use regtest or public signet"
        );
        if before.height == 0 {
            ensure!(
                before.hash == genesis_block(network).block_hash(),
                "wrong genesis"
            );
        }
        Ok(Self {
            network,
            before,
            watch: watch.into_iter().collect(),
            blocks: vec![],
        })
    }

    pub fn checkpoints(&self) -> Result<Vec<Checkpoint>> {
        let mut result = vec![self.before];
        for entry in &self.blocks {
            let height = result
                .last()
                .unwrap()
                .height
                .checked_add(1)
                .context("height overflow")?;
            result.push(Checkpoint {
                height,
                hash: entry.header()?.block_hash(),
            });
        }
        Ok(result)
    }

    pub fn tip(&self) -> Result<Checkpoint> {
        Ok(if let Some(last) = self.blocks.last() {
            Checkpoint {
                height: self
                    .before
                    .height
                    .checked_add(u32::try_from(self.blocks.len())?)
                    .context("height overflow")?,
                hash: last.header()?.block_hash(),
            }
        } else {
            self.before
        })
    }

    /// Reject disconnected blocks. Rewind explicitly when the trusted chain
    /// changes, then extend with full replacement blocks from the common tip.
    pub fn append(&mut self, block: &Block) -> Result<()> {
        let tip = self.tip()?;
        ensure!(
            tip.height < u32::MAX && block.header.prev_blockhash == tip.hash,
            "disconnected block"
        );
        check_work(&block.header, self.network)?;
        let included = Included::select(block, |tx| {
            settlement::marked(tx)
                || witness::candidate(tx)
                || crate::availability::anchor(tx)
                || crate::pqsb::reveals_lock(tx)
                || self.watch.contains(&tx.compute_txid())
        })?;
        self.blocks.push(Entry {
            header: serialize_hex(&block.header),
            included,
        });
        Ok(())
    }

    pub fn rewind(&mut self, ancestor: Checkpoint) -> Result<()> {
        let keep = ancestor
            .height
            .checked_sub(self.before.height)
            .context("reorg predates checkpoint")? as usize;
        let hash = if keep == 0 {
            self.before.hash
        } else {
            self.blocks
                .get(keep - 1)
                .context("ancestor beyond tip")?
                .header()?
                .block_hash()
        };
        ensure!(hash == ancestor.hash, "not a common ancestor");
        self.blocks.truncate(keep);
        Ok(())
    }

    /// Share one bitcoin inclusion with the wallet. This proves which bytes
    /// were committed. Payment verification needs the whole round below.
    pub fn inclusion(&self, network: Network, trusted: Checkpoint, id: Txid) -> Result<Self> {
        let view = self.verify(network, trusted)?;
        let compact = self.select(&view, [id])?;
        ensure!(compact.verify(network, trusted)?.transaction(id)? == view.transaction(id)?);
        Ok(compact)
    }

    /// Include exactly the selected publication parents and all their
    /// reveals. The verifier still needs an independent list of publishers,
    /// a trusted tip, initial credit state and any requested archives.
    pub fn publications(
        &self,
        network: Network,
        trusted: Checkpoint,
        expected: &[(Txid, crate::availability::Availability)],
    ) -> Result<Self> {
        let view = self.verify(network, trusted)?;
        let mut ids = BTreeSet::new();
        for &(id, mode) in expected {
            for tx in view.published_window(id, mode)?.dependencies {
                ensure!(ids.insert(tx), "overlapping publication receipts");
            }
        }
        let receipt = self.select(&view, ids)?;
        let reduced = receipt.verify(network, trusted)?;
        for &(id, mode) in expected {
            let original = view.published_window(id, mode)?;
            let compact = reduced.published_window(id, mode)?;
            ensure!(original == compact, "incomplete publication receipt");
        }
        Ok(receipt)
    }

    /// Keep the inclusion bundles needed for one round. A payment's
    /// deposit, parent, settlement and recovered data may be in different
    /// blocks. Retain the header path from the first dependency to the
    /// supplied tip, and never forward the indexer's watch list.
    pub fn receipt(&self, network: Network, trusted: Checkpoint, id: Txid) -> Result<Self> {
        let view = self.verify(network, trusted)?;
        let path = view.payment_path(id)?;
        let compact = self.select(&view, path.ids)?;
        compact.verify(network, trusted)?.payment(id)?;
        Ok(compact)
    }

    fn select(&self, view: &Verified, ids: impl IntoIterator<Item = Txid>) -> Result<Self> {
        let mut slots = BTreeMap::<usize, BTreeSet<u32>>::new();
        for id in ids {
            let located = view.transactions.get(&id).context("missing dependency")?;
            let slot = located
                .height
                .checked_sub(self.before.height)
                .and_then(|h| h.checked_sub(1))
                .context("dependency before index")? as usize;
            ensure!(slot < self.blocks.len(), "dependency after index");
            slots.entry(slot).or_default().insert(located.position);
        }
        let start = *slots.keys().next().context("empty selection")?;
        let before = Checkpoint {
            height: self.before.height + u32::try_from(start)?,
            hash: self.blocks[start].header()?.prev_blockhash,
        };
        let blocks = self
            .blocks
            .iter()
            .enumerate()
            .skip(start)
            .map(|(i, entry)| {
                let included = slots
                    .get(&i)
                    .map(|positions| {
                        entry
                            .included
                            .as_ref()
                            .context("missing inclusion bundle")?
                            .subset(&entry.header()?, positions)
                    })
                    .transpose()?;
                Ok(Entry {
                    header: entry.header.clone(),
                    included,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            network: self.network,
            before,
            blocks,
            watch: BTreeSet::new(),
        })
    }

    /// The caller supplies network, height and block hash out of band. Work
    /// sanity checks do not implement difficulty transitions or BIP325 rules.
    pub fn verify(&self, network: Network, trusted: Checkpoint) -> Result<Verified> {
        ensure!(
            matches!(network, Network::Regtest | Network::Signet) && self.network == network,
            "wrong chain"
        );
        ensure!(self.tip()? == trusted, "unexpected chain tip");
        if self.before.height == 0 {
            ensure!(
                self.before.hash == genesis_block(network).block_hash(),
                "wrong genesis"
            );
        }
        let mut tip = self.before;
        let mut transactions = BTreeMap::new();
        for entry in &self.blocks {
            let header = entry.header()?;
            ensure!(header.prev_blockhash == tip.hash, "broken header chain");
            check_work(&header, network)?;
            tip = Checkpoint {
                height: tip.height + 1,
                hash: header.block_hash(),
            };
            if let Some(bundle) = &entry.included {
                for (position, tx) in bundle.verify(&header)? {
                    let id = tx.compute_txid();
                    ensure!(
                        transactions
                            .insert(
                                id,
                                Located {
                                    height: tip.height,
                                    position,
                                    tx
                                }
                            )
                            .is_none(),
                        "duplicate transaction"
                    );
                }
            }
        }
        ensure!(tip == trusted, "wrong checkpoint");
        Ok(Verified { tip, transactions })
    }
}

fn check_work(header: &Header, network: Network) -> Result<()> {
    let target = header.target();
    ensure!(
        target <= bitcoin::consensus::Params::new(network).max_attainable_target,
        "out-of-range target"
    );
    header.validate_pow(target)?;
    Ok(())
}

struct Located {
    height: u32,
    position: u32,
    tx: Transaction,
}
impl Located {
    fn at(&self) -> (u32, u32) {
        (self.height, self.position)
    }
}

/// Authenticated inclusion is distinct from a proof-checked settlement.
pub struct Verified {
    tip: Checkpoint,
    transactions: BTreeMap<Txid, Located>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inclusion {
    pub height: u32,
    pub position: u32,
    pub txid: Txid,
    pub wtxid: Wtxid,
    pub confirmations: u32,
}

/// The same funding graph drives both receipt selection and replay.
/// A carrier spend can supply many pieces, including pieces from more
/// than one parent, but it belongs in the receipt only once.
struct PaymentPath<'a> {
    ids: BTreeSet<Txid>,
    parents: Vec<Transaction>,
    reveals: Vec<&'a Transaction>,
    last: Txid,
}

pub struct PaymentHistory {
    /// Inclusion of the transaction that pays the recipients.
    pub settlement: Inclusion,
    /// Last transaction required to verify the history on this branch.
    /// Its confirmation depth can be smaller than the payout's.
    pub completion: Inclusion,
    pub transfers: usize,
    pub groups: crate::visibility::PublicGroups,
    pub proof_bytes: usize,
    pub transcript_bytes: usize,
    pub payouts: Vec<Coin>,
    /// Service fees on the verified parents, separate from payment principal.
    pub publisher: Vec<Coin>,
    pub ledger: Ledger,
    pub(crate) transcript: Transcript,
}

impl PaymentHistory {
    /// Depth belongs to the last transaction needed by the verified
    /// history, even when the bitcoin payout appeared earlier.
    pub fn require_confirmations(&self, minimum: std::num::NonZeroU32) -> Result<()> {
        ensure!(
            self.completion.confirmations >= minimum.get(),
            "payment history has {} of {} required confirmations",
            self.completion.confirmations,
            minimum
        );
        Ok(())
    }
}

impl Verified {
    pub fn checkpoint(&self) -> Checkpoint {
        self.tip
    }

    pub fn transaction(&self, id: Txid) -> Result<&Transaction> {
        Ok(&self
            .transactions
            .get(&id)
            .context("transaction not included")?
            .tx)
    }

    pub(crate) fn matching_deposit(&self, output: &bitcoin::TxOut, payload: &[u8]) -> Result<Txid> {
        let mut matching = self.transactions.iter().filter(|(_, item)| {
            item.tx.output.first() == Some(output)
                && glyphteck_regtest::read_data(&item.tx).is_ok_and(|bytes| bytes == payload)
        });
        let (&id, _) = matching.next().context("missing sponsored deposit")?;
        ensure!(matching.next().is_none(), "repeated sponsored deposit");
        Ok(id)
    }

    pub fn inclusion(&self, id: Txid) -> Result<Inclusion> {
        let item = self
            .transactions
            .get(&id)
            .context("transaction not included")?;
        Ok(Inclusion {
            height: item.height,
            position: item.position,
            txid: id,
            wtxid: item.tx.compute_wtxid(),
            confirmations: self.tip.height - item.height + 1,
        })
    }

    /// Spenders actually included in this verified index, keyed by output
    /// number. A compact receipt can omit them. Absence is never a UTXO
    /// check. Validate the parent and the spend order on this branch.
    pub fn confirmed_spends(&self, parent: Txid) -> Result<BTreeMap<u32, Inclusion>> {
        let source = self
            .transactions
            .get(&parent)
            .context("parent not included")?;
        let mut spends = BTreeMap::new();
        for (&id, item) in &self.transactions {
            for input in &item.tx.input {
                let point = input.previous_output;
                if point.txid == parent {
                    ensure!(
                        item.at() > source.at() && (point.vout as usize) < source.tx.output.len(),
                        "invalid indexed spend"
                    );
                    ensure!(
                        spends.insert(point.vout, self.inclusion(id)?).is_none(),
                        "repeated indexed spend"
                    );
                }
            }
        }
        Ok(spends)
    }

    /// Discovery hints only. Check a known settlement id from the wallet.
    pub fn settlements(&self) -> impl Iterator<Item = Txid> + '_ {
        self.transactions
            .iter()
            .filter(|(_, v)| settlement::is_distribution(&v.tx))
            .map(|(id, _)| *id)
    }

    pub(crate) fn opening(&self, terms: Terms, ids: &[Txid]) -> Result<Opening> {
        ensure!(ids.len() == terms.funders, "missing deposit");
        let mut sources = ids
            .iter()
            .map(|id| self.transactions.get(id).context("deposit not included"))
            .collect::<Result<Vec<_>>>()?;
        sources.sort_by_key(|v| v.at());
        ensure!(
            sources.windows(2).all(|p| p[0].at() < p[1].at()),
            "repeated deposit"
        );
        let (coins, deposits) = sources
            .iter()
            .map(|item| backing(terms, &item.tx))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        Opening::from_deposits(terms, coins, deposits)
    }

    /// A txid alone cannot identify an approved witness.
    pub(crate) fn confirmed(&self, tx: &Transaction) -> Result<bool> {
        let Some(item) = self.transactions.get(&tx.compute_txid()) else {
            return Ok(false);
        };
        ensure!(
            &item.tx == tx,
            "confirmed transaction differs from approval"
        );
        Ok(true)
    }

    pub(crate) fn transactions(&self) -> impl Iterator<Item = &Transaction> + Clone {
        self.transactions.values().map(|item| &item.tx)
    }

    /// Pending and confirmed payments share the proof, roster, fee and payout
    /// rules. Only the public receipt requires all pieces to have confirmed.
    fn check_settlement(
        &self,
        tx: &Transaction,
        parents: &[Transaction],
        read: impl FnOnce(Terms) -> Result<WitnessPlan>,
    ) -> Result<CheckedSettlement> {
        ensure!(
            settlement::is_distribution(tx)
                && !parents.is_empty()
                && parents.len() == tx.input.len(),
            "not a settlement"
        );
        let terms = Terms::new(
            parents.len(),
            0,
            tx.output.len().checked_sub(1).context("missing payouts")?,
            witness::Layout::from_parent(&parents[0])?,
        )?;
        let mut sources = Vec::new();
        let mut locks = LockSet::default();
        for (input, parent) in tx.input.iter().zip(parents) {
            let point = input.previous_output;
            ensure!(
                parent.compute_txid() == point.txid && point.vout == 0 && parent.input.len() == 1,
                "invalid reserve dependency"
            );
            let source = parent.input[0].previous_output;
            ensure!(source.vout == 0, "invalid funding dependency");
            for entry in [input, &parent.input[0]] {
                locks.check(entry.witness.last().context("missing spend script")?)?;
            }
            sources.push(source.txid);
        }
        let Opening { mut ledger, coins } = self.opening(terms, &sources)?;
        let publication = check_parents(&coins, parents, read(terms)?)?;
        let transcript = Transcript::read(&publication.parts)?;
        let payees = transcript.apply(terms, &mut ledger, &publication.rows)?;
        let outputs = distribution(&publication.parts, &publication.coins, &payees)?;
        let fee = verify_inputs(&publication.coins, tx, &outputs, Purpose::Joint)?;
        Ok(CheckedSettlement {
            ledger,
            transcript,
            fee,
            publisher: publication.publisher,
            parts: publication.parts,
        })
    }

    pub(crate) fn check_package(
        &self,
        tx: &Transaction,
        publication: &[Transaction],
    ) -> Result<(WitnessPlan, u64)> {
        let parents = publication
            .get(..tx.input.len())
            .context("missing parent")?;
        let checked =
            self.check_settlement(tx, parents, |terms| WitnessPlan::read(terms, publication))?;
        Ok((checked.parts, checked.fee))
    }

    /// Recover one standalone window. Its position is the last required
    /// transaction, so an unrevealed parent cannot reserve an earlier slot.
    /// Accept only the canonical single-parent publisher package here.
    /// This order proves neither completeness nor a right to a bitcoin exit.
    pub fn published_window(
        &self,
        parent: Txid,
        mode: crate::availability::Availability,
    ) -> Result<PublishedWindow> {
        self.read_publication(parent, mode, &[])
    }

    /// The caller has checked the opening credits against its funding
    /// rules and built its payment book. Require an exact copy on chain,
    /// including all encrypted deposit memos. Never issue ledger credit
    /// from the publisher's data alone.
    pub fn published_after_credits(
        &self,
        parent: Txid,
        approved: &[crate::ledger::DepositBody],
    ) -> Result<PublishedWindow> {
        let frames = crate::PaymentWindow::credit_frames(approved)?;
        self.read_publication(parent, crate::availability::Availability::Full, &frames)
    }

    fn read_publication(
        &self,
        parent: Txid,
        mode: crate::availability::Availability,
        prefix: &[u8],
    ) -> Result<PublishedWindow> {
        use crate::availability::Availability;
        let start = self
            .transactions
            .get(&parent)
            .context("missing publisher transaction")?;
        let mut dependencies = vec![parent];
        let (end, bytes, carrier) = match mode {
            Availability::Commitment => {
                let bytes = glyphteck_regtest::read_data(&start.tx)?;
                ensure!(
                    crate::availability::anchor(&start.tx),
                    "unrecognized commitment"
                );
                (start, bytes.to_vec(), None)
            }
            Availability::Full | Availability::DetachedProofs => {
                let layout = witness::Layout::from_parent(&start.tx)?;
                let terms = Terms::new(1, 0, 1, layout)?;
                let mut reveals = self
                    .transactions
                    .values()
                    .filter(|candidate| {
                        candidate.tx.input.iter().any(|input| {
                            input.previous_output.txid == parent
                                && input.previous_output.vout >= layout.first() as u32
                        })
                    })
                    .collect::<Vec<_>>();
                reveals.sort_by_key(|item| item.at());
                let first = reveals.first().context("missing reveal")?;
                ensure!(first.at() > start.at(), "reveal before parent");
                dependencies.extend(reveals.iter().map(|item| item.tx.compute_txid()));
                let last = *reveals.last().context("missing reveal")?;
                // A fee sponsor may add an input or regroup claims. Require
                // every original outpoint and its exact committed opening.
                // The price recording still verifies the canonical fee plan.
                let plan = WitnessPlan::from_spends(
                    terms,
                    std::slice::from_ref(&start.tx),
                    reveals.iter().map(|item| &item.tx),
                )?;
                let payments = plan
                    .bytes()
                    .strip_prefix(prefix)
                    .context("opening credit mismatch")?;
                let bytes = mode.unpad(payments)?.to_vec();
                (last, bytes, Some(layout.carrier()))
            }
        };
        Ok(PublishedWindow {
            dependencies,
            position: crate::ordering::Position {
                height: end.height,
                index: end.position,
            },
            mode,
            bytes,
            carrier,
        })
    }

    fn payment_path(&self, id: Txid) -> Result<PaymentPath<'_>> {
        let joint = self
            .transactions
            .get(&id)
            .context("settlement not included")?;
        let tx = &joint.tx;
        ensure!(settlement::is_distribution(tx), "not a settlement");
        let mut ids = BTreeSet::from([id]);
        let mut rewards = BTreeMap::new();
        let mut parents = Vec::new();
        for input in &tx.input {
            let item = self
                .transactions
                .get(&input.previous_output.txid)
                .context("missing carrier parent")?;
            let source = item
                .tx
                .input
                .first()
                .context("missing deposit input")?
                .previous_output;
            let deposit = self
                .transactions
                .get(&source.txid)
                .context("missing deposit")?;
            ensure!(
                deposit.at() < item.at() && item.at() < joint.at(),
                "invalid funding order"
            );
            let parent = input.previous_output.txid;
            let first = witness::Layout::from_parent(&item.tx)?.first() as u32;
            ensure!(
                rewards.insert(parent, (first, item.at())).is_none(),
                "duplicate carrier parent"
            );
            ids.extend([parent, source.txid]);
            parents.push(item.tx.clone());
        }
        let mut reveals = Vec::new();
        let mut last = (joint.at(), id);
        for (&txid, item) in &self.transactions {
            let mut required = false;
            for input in &item.tx.input {
                let point = input.previous_output;
                if let Some(&(first, after)) = rewards.get(&point.txid)
                    && point.vout >= first
                {
                    ensure!(item.at() > after, "reveal before parent");
                    required = true;
                }
            }
            if required {
                ids.insert(txid);
                reveals.push(&item.tx);
                last = last.max((item.at(), txid));
            }
        }
        Ok(PaymentPath {
            ids,
            parents,
            reveals,
            last: last.1,
        })
    }

    fn checked_payment(&self, id: Txid) -> Result<(PaymentPath<'_>, CheckedSettlement)> {
        let path = self.payment_path(id)?;
        let checked = self.check_settlement(self.transaction(id)?, &path.parents, |terms| {
            WitnessPlan::from_spends(terms, &path.parents, path.reveals.iter().copied())
        })?;
        Ok((path, checked))
    }

    /// Rebuild a portable relay package from a complete, verified receipt.
    /// Keep the actual signed parents and payout. Recreate the data-only
    /// spends from their openings, never a third party's inputs or outputs.
    /// The recipient must check the package against the current branch and
    /// mempool before relay. A receipt for an old tip cannot confer credit.
    pub fn payment_package(&self, id: Txid) -> Result<crate::PendingSettlement> {
        let (path, checked) = self.checked_payment(id)?;
        let mut publication = path.parents;
        let reveals = checked.parts.reveals(&publication)?;
        publication.extend(reveals);
        Ok(crate::PendingSettlement {
            publication,
            settlement: self.transaction(id)?.clone(),
        })
    }

    pub fn payment(&self, id: Txid) -> Result<PaymentHistory> {
        let (path, checked) = self.checked_payment(id)?;
        let tx = self.transaction(id)?;
        let CheckedSettlement {
            ledger,
            transcript,
            parts,
            publisher,
            ..
        } = checked;
        let payouts = (0..parts.terms.exits)
            .map(|i| Coin::at(tx, i))
            .collect::<Result<Vec<_>>>()?;
        Ok(PaymentHistory {
            settlement: self.inclusion(id)?,
            completion: self.inclusion(path.last)?,
            transfers: transcript.transfers(),
            groups: crate::visibility::PublicGroups::measure(&ledger, &transcript)?,
            proof_bytes: transcript.size()?.1,
            transcript_bytes: parts.bytes().len(),
            payouts,
            publisher,
            transcript,
            ledger,
        })
    }
}

/// Data authenticated by the Bitcoin index. No wallet state is updated
/// until the archive, verifier, proof and current debit set all agree.
#[derive(PartialEq, Eq)]
pub struct PublishedWindow {
    dependencies: Vec<Txid>,
    mode: crate::availability::Availability,
    position: crate::ordering::Position,
    bytes: Vec<u8>,
    carrier: Option<crate::witness::Carrier>,
}
impl PublishedWindow {
    pub fn position(&self) -> crate::ordering::Position {
        self.position
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn carrier(&self) -> Option<crate::witness::Carrier> {
        self.carrier
    }

    pub(crate) fn unpack(
        &self,
        archive: crate::ordering::Archive<'_>,
    ) -> Result<crate::PaymentWindow> {
        use crate::ordering::Archive;
        match archive {
            Archive::Bytes(data) => self.mode.restore(&self.bytes, data),
            Archive::Shards(a, b) => self.mode.recover(&self.bytes, a, b),
        }
    }
    pub fn apply(
        &self,
        book: &mut crate::ordering::PaymentBook,
        archive: &[u8],
    ) -> Result<crate::PaymentWindow> {
        let window = self.unpack(crate::ordering::Archive::Bytes(archive))?;
        book.accept(self.position, &window)?;
        Ok(window)
    }

    /// Validate two independent archive pieces against the actual chain
    /// commitment before verifying any spend or advancing the book.
    pub fn apply_shards(
        &self,
        book: &mut crate::ordering::PaymentBook,
        first: &[u8],
        second: &[u8],
    ) -> Result<crate::PaymentWindow> {
        let window = self.unpack(crate::ordering::Archive::Shards(first, second))?;
        book.accept(self.position, &window)?;
        Ok(window)
    }
}

struct CheckedSettlement {
    ledger: Ledger,
    transcript: Transcript,
    parts: WitnessPlan,
    publisher: Vec<Coin>,
    fee: u64,
}

/// A wallet checks the actual transaction and witness paths, not just a
/// coordinator's list of principal amounts. The node supplies the tip.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct FundingProof {
    pub terms: Terms,
    pub network: Network,
    pub checkpoint: Checkpoint,
    pub index: Index,
    pub deposits: Vec<Txid>,
}

impl FundingProof {
    pub fn regtest(chain: &crate::chain::Chain) -> Result<Self> {
        let terms = chain.terms;
        ensure!(
            chain.blocks.len() == terms.ready() as usize,
            "not the funded checkpoint"
        );
        let deposits = chain
            .deposits()?
            .coins
            .iter()
            .map(|c| c.point.txid)
            .collect();
        let network = Network::Regtest;
        let mut index = Index::new(
            network,
            Checkpoint {
                height: 0,
                hash: genesis_block(network).block_hash(),
            },
            [],
        )?;
        for block in crate::chain::Chain::decode(&chain.blocks)? {
            index.append(&block)?;
        }
        let checkpoint = index.tip()?;
        let view = index.verify(network, checkpoint)?;
        Self::new(terms, &index, &view, deposits)
    }

    pub fn new(terms: Terms, index: &Index, view: &Verified, deposits: Vec<Txid>) -> Result<Self> {
        let result = Self {
            terms,
            network: index.network,
            checkpoint: view.tip,
            index: index.select(view, deposits.iter().copied())?,
            deposits,
        };
        result.opening()?;
        Ok(result)
    }

    pub fn opening(&self) -> Result<Opening> {
        Ok(self.funded()?.0)
    }

    /// Age starts when the last required deposit actually confirms. A
    /// later copy of this index must not reset any wallet's time limit.
    pub fn funded(&self) -> Result<(Opening, u32)> {
        let t = self.terms;
        Terms::new(t.funders, t.refunds, t.exits, t.layout)?;
        let view = self.index.verify(self.network, self.checkpoint)?;
        let opening = view.opening(self.terms, &self.deposits)?;
        let last = opening.coins.last().context("missing deposits")?;
        let height = view.inclusion(last.point.txid)?.height;
        Ok((opening, height))
    }
}
