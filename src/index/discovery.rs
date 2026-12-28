//! Local BIP158 discovery of known scripts. Every wallet receives the
//! same filters. A provider still sees which blocks it is asked to send.
//! Basic filters cannot find encrypted notes or OP_RETURN markers.
//! Obtain both the Bitcoin and BIP157 filter checkpoints independently.

use super::*;
use bitcoin::{
    OutPoint, ScriptBuf,
    bip158::{BlockFilter, FilterHeader},
    hashes::Hash as _,
};
use glyphteck_delivery::{
    local::{decode, encode},
    recovery::Backup,
};
use std::num::NonZeroUsize;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    pub chain: Checkpoint,
    pub filter: FilterHeader,
}

/// Choose up front what a block provider can learn from the request list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fetch {
    /// Fetch every block even if none of the scripts match.
    All,
    /// Request a whole page only when a basic filter on it matches.
    Pages(NonZeroUsize),
}

// The sealed record is private. Store the inclusion evidence once. Never
// persist a second list of balances or trust one supplied by a server.
#[derive(Clone, Serialize, Deserialize)]
struct Snapshot {
    index: Index,
    scripts: BTreeSet<ScriptBuf>,
    // One filter checkpoint per retained height, including the start.
    filters: Vec<[u8; 32]>,
}

/// Keep the script selection and matches local. Only block identifiers
/// leave the wallet. Missing evidence never proves an output unspent.
pub struct History {
    saved: Snapshot,
    seen: Observations,
}

#[derive(Default)]
struct Observations {
    outputs: BTreeMap<OutPoint, Coin>,
    spends: BTreeMap<OutPoint, Txid>,
}

/// A proposed extension. An interrupted or incorrect fetch does not replace
/// the last checked history.
pub struct Scan<'a> {
    history: &'a mut History,
    filters: Vec<[u8; 32]>,
    extension: Index,
    tip: Checkpoint,
    requests: BTreeMap<usize, Checkpoint>,
}

impl History {
    /// Start before the earliest receipt. Changing the script set requires
    /// a scan from the beginning of the relevant interval.
    pub fn new(
        network: Network,
        before: Point,
        scripts: impl IntoIterator<Item = ScriptBuf>,
    ) -> Result<Self> {
        let scripts: BTreeSet<_> = scripts.into_iter().collect();
        ensure!(
            !scripts.is_empty() && scripts.iter().all(|s| !s.is_op_return() && !s.is_empty()),
            "basic filters need spendable scripts"
        );
        let saved = Snapshot {
            index: Index::new(network, before.chain, [])?,
            scripts,
            filters: vec![before.filter.to_byte_array()],
        };
        Ok(Self {
            saved,
            seen: Observations::default(),
        })
    }

    /// Sensitive plaintext for the wallet's encrypted record only. The
    /// separate inclusion index contains neither scripts to watch nor filters.
    pub fn export_secret(&self) -> Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(encode(&self.saved)?))
    }

    /// Rebuild observations from included transactions in block order.
    /// The caller must independently know the interval and script set.
    pub fn restore(
        backup: &Backup,
        network: Network,
        before: Point,
        trusted: Point,
        scripts: impl IntoIterator<Item = ScriptBuf>,
    ) -> Result<Self> {
        let saved: Snapshot = decode(&backup.reopen()?.recover()?)?;
        ensure!(
            saved.index.network == network
                && saved.index.before == before.chain
                && saved.filters.first() == Some(&before.filter.to_byte_array())
                && saved.scripts == scripts.into_iter().collect::<BTreeSet<_>>(),
            "different scan history"
        );
        Self::rebuild(saved, trusted)
    }

    /// A different tip at a previously scanned height requires a rewind
    /// to a common Bitcoin and filter checkpoint before extending again.
    pub fn rewind(&self, ancestor: Point) -> Result<Self> {
        let mut saved = self.saved.clone();
        saved.index.rewind(ancestor.chain)?;
        saved.filters.truncate(saved.index.blocks.len() + 1);
        Self::rebuild(saved, ancestor)
    }

    fn rebuild(saved: Snapshot, trusted: Point) -> Result<Self> {
        ensure!(
            saved.index.watch.is_empty()
                && saved.filters.len() == saved.index.blocks.len() + 1
                && saved.filters.last() == Some(&trusted.filter.to_byte_array()),
            "wrong scan checkpoint"
        );
        let checked = saved.index.verify(saved.index.network, trusted.chain)?;
        let mut ordered = checked.transactions.values().collect::<Vec<_>>();
        ordered.sort_unstable_by_key(|t| t.at());
        let mut seen = Observations::default();
        let empty = Observations::default();
        for located in ordered {
            ensure!(
                seen.record(&located.tx, &saved.scripts, &empty)?,
                "unrelated scan entry"
            );
        }
        Ok(Self { saved, seen })
    }

    pub fn index(&self) -> &Index {
        &self.saved.index
    }

    /// Outputs first seen in this interval, including ones later spent.
    pub fn outputs(&self) -> &BTreeMap<OutPoint, Coin> {
        &self.seen.outputs
    }

    /// Confirmed spends, including across successive filter requests.
    pub fn spends(&self) -> &BTreeMap<OutPoint, Txid> {
        &self.seen.spends
    }

    /// Check both chains before deriving any data-dependent requests.
    /// A larger fetch width groups hits by page, starting after our tip.
    pub fn scan(
        &mut self,
        trusted: Point,
        frames: &[(Header, BlockFilter)],
        fetch: Fetch,
    ) -> Result<Scan<'_>> {
        let before = self.index().tip()?;
        ensure!(
            !frames.is_empty()
                && trusted.chain.height.checked_sub(before.height)
                    == Some(u32::try_from(frames.len())?),
            "unexpected scan interval"
        );
        let mut filters = Vec::with_capacity(frames.len());
        // The prefix is immutable and was checked when built or restored.
        // Validate only new headers and inclusion evidence on this update.
        let mut extension = Index::new(self.index().network, before, [])?;
        let mut filter_tip =
            FilterHeader::from_byte_array(*self.saved.filters.last().context("missing filter")?);
        for (header, filter) in frames {
            ensure!(
                !filter.content.is_empty() && filter.content.len() <= 4_000_000,
                "invalid basic filter length"
            );
            filter_tip = filter.filter_header(&filter_tip);
            filters.push(filter_tip.to_byte_array());
            extension.blocks.push(Entry {
                header: serialize_hex(header),
                included: None,
            });
        }
        ensure!(filter_tip == trusted.filter, "wrong filter checkpoint");
        extension.verify(extension.network, trusted.chain)?;
        let checkpoints = extension.checkpoints()?;
        let mut requests = BTreeMap::new();
        match fetch {
            Fetch::All => requests.extend(checkpoints.into_iter().skip(1).enumerate()),
            Fetch::Pages(width) => {
                for (page, slice) in frames.chunks(width.get()).enumerate() {
                    for (header, filter) in slice {
                        if filter.match_any(
                            &header.block_hash(),
                            self.saved.scripts.iter().map(|s| s.as_bytes()),
                        )? {
                            let offset = page * width.get();
                            requests.extend(
                                (offset..offset + slice.len()).map(|i| (i, checkpoints[i + 1])),
                            );
                            break;
                        }
                    }
                }
            }
        }
        Ok(Scan {
            history: self,
            filters,
            extension,
            tip: trusted.chain,
            requests,
        })
    }
}

impl Observations {
    fn record(
        &mut self,
        tx: &Transaction,
        scripts: &BTreeSet<ScriptBuf>,
        prior: &Self,
    ) -> Result<bool> {
        let mut hit = false;
        for input in &tx.input {
            let from = input.previous_output;
            if self.outputs.contains_key(&from) || prior.outputs.contains_key(&from) {
                ensure!(
                    !prior.spends.contains_key(&from)
                        && self.spends.insert(from, tx.compute_txid()).is_none(),
                    "repeated outpoint"
                );
                hit = true;
            }
        }
        for (vout, out) in tx.output.iter().enumerate() {
            if scripts.contains(&out.script_pubkey) {
                let coin = Coin::at(tx, vout)?;
                ensure!(
                    !prior.outputs.contains_key(&coin.point)
                        && self.outputs.insert(coin.point, coin).is_none(),
                    "duplicate coin"
                );
                hit = true;
            }
        }
        Ok(hit)
    }
}

impl Scan<'_> {
    pub fn requests(&self) -> impl ExactSizeIterator<Item = Checkpoint> + '_ {
        self.requests.values().copied()
    }

    /// Only checked transactions matching the actual scripts and outpoints
    /// enter the history. This alone cannot verify a whole shielded payment.
    pub fn read(mut self, mut fetch: impl FnMut(Checkpoint) -> Result<Block>) -> Result<()> {
        let mut extra = Observations::default();
        for (i, expected) in self.requests {
            let block = fetch(expected)?;
            ensure!(block.block_hash() == expected.hash, "wrong candidate block");
            let mut selected = BTreeSet::new();
            for tx in block.txdata.iter().skip(1) {
                if extra.record(tx, &self.history.saved.scripts, &self.history.seen)? {
                    selected.insert(tx.compute_txid());
                }
            }
            self.extension.blocks[i].included =
                Included::select(&block, |tx| selected.contains(&tx.compute_txid()))?;
        }
        self.extension.verify(self.extension.network, self.tip)?;
        // Publish all changes together after the last fallible operation.
        self.history
            .saved
            .index
            .blocks
            .extend(self.extension.blocks);
        self.history.saved.filters.extend(self.filters);
        self.history.seen.outputs.extend(extra.outputs);
        self.history.seen.spends.extend(extra.spends);
        Ok(())
    }
}
