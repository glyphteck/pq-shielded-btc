//! A row of reward outputs. Only data rewards can use taproot. The
//! funder's reserve, any service payment and every payout remain P2WSH.
use super::{COUNT, PIECE, RATE, reveal};
use anyhow::{Context, Result, ensure};
use bitcoin::{Amount, Script, Transaction, TxIn, VarInt};
use serde::{Deserialize, Serialize};

const PAGE: usize = 512;
// One 38-byte header and seven PUSHDATA2 pushes fit exactly.
const WSH_LIMIT: usize = 3_600 - 43 - 7 * 3;
const TAP_LIMIT: usize = 740 * PAGE;
const STEP: usize = 4;
const MAX_BYTES: usize = 256 * COUNT * PIECE;

// One canonical data push per page. A single reveal has enough space
// left for its parent in the stock package policy budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Carrier {
    P2wsh,
    Taproot,
}

/// What an observer can infer about unpadded length. Both choices
/// publish equal-sized pieces across all funders.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Padding {
    Bucket,
    Tight,
}

/// Who submits the witnesses. The fee is optional and never buys authority
/// over a principal output. All funders in a round choose the same policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Publisher {
    Direct,
    Service,
}

impl Publisher {
    pub fn charge(self) -> u64 {
        match self {
            Self::Direct => 0,
            Self::Service => super::SERVICE,
        }
    }
    pub(crate) fn paid(self) -> bool {
        self == Self::Service
    }
    pub(crate) fn first(self) -> usize {
        1 + usize::from(self.paid())
    }
    pub(crate) fn from_parent(tx: &Transaction) -> Self {
        // A service output is P2WSH. Every P2WSH reward is strictly
        // smaller. A taproot reward is distinguished by its program.
        if tx
            .output
            .get(1)
            .is_some_and(|out| out.script_pubkey.is_p2wsh() && out.value.to_sat() == super::SERVICE)
        {
            Self::Service
        } else {
            Self::Direct
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Layout {
    carrier: Carrier,
    publisher: Publisher,
    pieces: usize,
    width: usize,
}

impl Carrier {
    fn limit(self) -> usize {
        match self {
            Self::P2wsh => WSH_LIMIT,
            Self::Taproot => TAP_LIMIT,
        }
    }
}

impl Padding {
    /// Price one participant's equal share. Bucket fills whole 3,500-byte
    /// pieces or 512-byte pages. Tight fills to four bytes per piece so
    /// the parent fee unambiguously commits the decoder to a width.
    pub(crate) fn row(
        self,
        carrier: Carrier,
        bytes: usize,
        publisher: Publisher,
    ) -> Result<Layout> {
        ensure!((1..=MAX_BYTES).contains(&bytes), "invalid row size");
        let (limit, unit) = match (self, carrier) {
            (Self::Bucket, Carrier::P2wsh) => (PIECE, PIECE),
            (Self::Bucket, Carrier::Taproot) => (TAP_LIMIT, PAGE),
            (Self::Tight, _) => (carrier.limit(), STEP),
        };
        let pieces = bytes.div_ceil(limit);
        let width = (bytes.div_ceil(pieces * unit) * unit).max(PAGE);
        let layout = Layout {
            carrier,
            publisher,
            pieces,
            width,
        };
        layout.validate(1)?;
        Ok(layout)
    }
}

impl Layout {
    #[cfg(test)]
    pub(crate) fn p2wsh(pieces: usize) -> Self {
        Self {
            carrier: Carrier::P2wsh,
            publisher: Publisher::Service,
            pieces,
            width: PIECE,
        }
    }
    pub(crate) fn publisher(self) -> Publisher {
        self.publisher
    }
    pub(crate) fn first(self) -> usize {
        self.publisher.first()
    }
    pub(crate) fn validate(self, funders: usize) -> Result<()> {
        let row = self
            .width
            .checked_mul(self.pieces)
            .context("row size overflow")?;
        ensure!(
            funders > 0 && row <= MAX_BYTES / funders,
            "publication too large"
        );
        // The wire commits to geometry. A full-sized piece may meet both
        // policies. The signer checks its chosen padding against the plan.
        ensure!(
            self.pieces > 0
                && (PAGE..=self.carrier.limit()).contains(&self.width)
                && self.width.is_multiple_of(STEP),
            "invalid piece width"
        );
        let complete_buckets = self.carrier == Carrier::P2wsh && self.width == PIECE;
        ensure!(
            complete_buckets || self.pieces == row.div_ceil(self.carrier.limit()),
            "noncanonical carrier layout"
        );
        Ok(())
    }
    pub(crate) fn carrier(self) -> Carrier {
        self.carrier
    }
    pub(crate) fn pieces(self) -> usize {
        self.pieces
    }
    pub(crate) fn width(self) -> usize {
        self.width
    }
    pub(crate) fn row_bytes(self) -> usize {
        self.pieces * self.width
    }
    pub(crate) fn group(self) -> usize {
        match self.carrier {
            Carrier::P2wsh => COUNT,
            Carrier::Taproot => 1,
        }
    }
    /// Balance pushes instead of leaving a short tail. For a width of
    /// at least 512, all pushes are 256..=512 and have a 3-byte prefix.
    pub(super) fn chunks(self) -> impl Iterator<Item = std::ops::Range<usize>> {
        let count = self.width.div_ceil(PAGE);
        let start = move |i: usize| i * (self.width / count) + i.min(self.width % count);
        (0..count).map(move |i| start(i)..start(i + 1))
    }
    pub(super) fn script_size(self) -> usize {
        // OP_0 OP_IF, 38-byte header, PUSHDATA2 chunks, OP_ENDIF OP_TRUE.
        43 + self.width + 3 * self.width.div_ceil(PAGE)
    }
    /// Compute witness weight without allocating the payload. Verify the
    /// result against every actual serialized reveal before signing.
    pub(crate) fn reveal_fee(self, count: usize) -> Result<u64> {
        ensure!((1..=self.group()).contains(&count), "invalid reveal size");
        let tx = reveal(&[0; 32], 0, vec![TxIn::default(); count])?;
        let size = self.script_size();
        let control = if self.carrier == Carrier::Taproot {
            34
        } else {
            0
        };
        let witness = 1 + VarInt(size as u64).size() + size + control;
        let weight = 4 * tx.base_size() + 2 + count * witness;
        ensure!(weight <= 400_000, "oversized reveal");
        Ok(RATE * weight.div_ceil(4) as u64)
    }
    pub(super) fn rewards(self) -> Result<Vec<Amount>> {
        self.validate(1)?;
        let mut amounts = Vec::with_capacity(self.pieces);
        while amounts.len() < self.pieces {
            let count = (self.pieces - amounts.len()).min(self.group());
            let fee = self.reveal_fee(count)?;
            let count = count as u64;
            amounts.extend(
                (0..count).map(|i| Amount::from_sat(fee / count + u64::from(i < fee % count))),
            );
        }
        if self.carrier == Carrier::P2wsh {
            ensure!(
                amounts.iter().all(|a| a.to_sat() < super::SERVICE),
                "ambiguous service payment"
            );
        }
        Ok(amounts)
    }
    pub(crate) fn cost(self) -> Result<u64> {
        let amounts = self.rewards()?;
        let skeleton = vec![crate::pqsb::pay([0; 32], 0); self.first() + self.pieces];
        // The two programs have the same serialized length.
        let parent = crate::pqsb::fee(&skeleton);
        ensure!(parent <= RATE * 100_000, "oversized publication parent");
        Ok(parent + self.publisher.charge() + amounts.iter().map(|a| a.to_sat()).sum::<u64>())
    }
    pub(crate) fn from_parent(tx: &Transaction) -> Result<Self> {
        let publisher = Publisher::from_parent(tx);
        let offset = publisher.first();
        let first = tx.output.get(offset).context("missing claim")?;
        let n = tx.output.len() - offset;
        let carrier = if first.script_pubkey.is_p2wsh() {
            Carrier::P2wsh
        } else {
            ensure!(first.script_pubkey.is_p2tr(), "unknown data output");
            Carrier::Taproot
        };
        // Raising the width by four bytes raises the first claim by at
        // least RATE sats even after group fee splitting and rounding.
        // Verify the entire reward vector after inverting the first value.
        let (mut lo, mut hi) = (PAGE / STEP, carrier.limit() / STEP);
        let candidate = |units| Self {
            carrier,
            publisher,
            pieces: n,
            width: units * STEP,
        };
        let count = n.min(candidate(lo).group());
        while lo < hi {
            let mid = (lo + hi) / 2;
            let reward = candidate(mid).reveal_fee(count)?.div_ceil(count as u64);
            if reward < first.value.to_sat() {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let layout = candidate(lo);
        layout.validate(1)?;
        for (out, expected) in tx.output[offset..].iter().zip(layout.rewards()?) {
            ensure!(
                layout.matches(&out.script_pubkey) && out.value == expected,
                "wrong data reward"
            );
        }
        Ok(layout)
    }
    pub(crate) fn matches(self, script: &Script) -> bool {
        match self.carrier {
            Carrier::P2wsh => script.is_p2wsh(),
            Carrier::Taproot => script.is_p2tr(),
        }
    }
}
