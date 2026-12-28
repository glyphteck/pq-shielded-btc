//! Competing payment publishers with a bounded set of recent anchors.
//! A client supplies confirmed transaction positions from its chosen chain
//! in order. Rebuild from the agreed funding and surviving publications
//! on a fork. No author-supplied root, pool binding or height is trusted.
//! The ordinary joint settlement protocol still requires the current root.

use crate::{PaymentWindow, ledger::Ledger, spend_air::Hash};
use anyhow::{Context, Result, ensure};
use bitcoin::Txid;
use std::collections::VecDeque;

/// Full publication uses an empty byte slice. Both other choices require
/// either the checked archive or two distinct storage pieces.
#[derive(Clone, Copy)]
pub enum Archive<'a> {
    Bytes(&'a [u8]),
    Shards(&'a [u8], &'a [u8]),
}

/// Membership in this list is agreed outside the index. An index cannot
/// certify that every publisher is present or that no payment was omitted.
#[derive(Clone, Copy)]
pub struct Submission<'a> {
    pub parent: Txid,
    pub availability: crate::availability::Availability,
    pub archive: Archive<'a>,
}

pub struct Decision {
    pub parent: Txid,
    pub position: Position,
    pub outcome: Result<usize>,
}

/// Confirmed position of the final transaction needed to read a window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    pub height: u32,
    pub index: u32,
}

pub struct PaymentBook {
    ledger: Ledger,
    // Each payment appends notes. An anchor uniquely identifies a prior
    // accepted state of this history. Its pool includes the ordered prefix.
    previous: VecDeque<(u32, Hash)>,
    lookback: usize,
    last: Position,
}

impl PaymentBook {
    /// The caller has already verified funding at the given position.
    /// A zero lookback serializes every update against the latest root.
    pub fn new(ledger: Ledger, funding: Position, lookback: usize) -> Self {
        Self {
            ledger,
            previous: VecDeque::new(),
            lookback,
            last: funding,
        }
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Finish processing this history without copying the verified ledger.
    pub fn into_ledger(self) -> Ledger {
        self.ledger
    }

    pub fn tip(&self) -> Position {
        self.last
    }

    /// Replay one agreed interval from a previously verified point.
    /// Missing or unauthenticated bytes abort the interval. Once all data
    /// is present, each proof is judged against the live book in Bitcoin
    /// order. An invalid window changes no balances and cannot prevent
    /// a later valid submission. A replacement branch starts from its
    /// surviving prefix, never from a result on the displaced branch.
    pub fn follow(
        mut self,
        chain: &crate::index::Verified,
        submissions: &[Submission<'_>],
    ) -> Result<(Self, Vec<Decision>)> {
        let mut ordered = Vec::with_capacity(submissions.len());
        for item in submissions {
            let located = chain.published_window(item.parent, item.availability)?;
            ensure!(
                located.position() > self.last,
                "submission before starting position"
            );
            let window = located.unpack(item.archive)?;
            ordered.push((located.position(), item.parent, window));
        }
        ordered.sort_unstable_by_key(|(position, _, _)| *position);
        ensure!(
            ordered.windows(2).all(|w| w[0].0 != w[1].0),
            "duplicate publication position"
        );
        let mut decisions = Vec::with_capacity(ordered.len());
        for (position, parent, window) in ordered {
            let outcome = self.accept(position, &window).map(|()| window.len());
            decisions.push(Decision {
                parent,
                position,
                outcome,
            });
        }
        Ok((self, decisions))
    }

    /// Two publishers can independently prove disjoint spends on a common
    /// anchor. First confirmed use wins. A conflict rejects the entire later
    /// window, including its unrelated payments, without changing the tip.
    pub fn accept(&mut self, position: Position, window: &PaymentWindow) -> Result<()> {
        ensure!(
            position > self.last && position.index != 0,
            "unexpected transaction order"
        );
        let anchor = window
            .spends()
            .next()
            .context("empty payment window")?
            .anchor;
        let tip = (self.ledger.tree().len(), self.ledger.pool());
        let binding = if anchor == tip.0 {
            tip.1
        } else {
            self.previous
                .iter()
                .rev()
                .find(|(n, _)| *n == anchor)
                .map(|(_, pool)| *pool)
                .context("unavailable payment anchor")?
        };
        // PaymentWindow enforces a single anchor for every spend. Always
        // check the live markers even for a valid proof of an older root.
        window.apply_bound(&mut self.ledger, position.height, binding)?;
        if self.lookback != 0 {
            if self.previous.len() == self.lookback {
                self.previous.pop_front();
            }
            self.previous.push_back(tip);
        }
        self.last = position;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/rounds/ordering.rs"]
mod tests;
