//! Publication choices for a *payment window*. Bitcoin orders the anchor.
//! Wallets verify the exact same original proof in every mode. The external
//! variants need a source of data outside Bitcoin, even after confirmation.
//! These helpers never authorize an exit or mutate a wallet balance.

use crate::{
    PaymentWindow,
    ledger::{Envelope, MAX_ENVELOPE_BYTES, hash_domain},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

const MAGIC: &[u8; 4] = b"gsa1";
const HEADER: usize = 4 + 1 + 4 + 32;
const LIMIT: usize = 2 * (MAX_ENVELOPE_BYTES + 4);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Availability {
    /// The original framed window. No archive dependency.
    Full,
    /// Encrypted notes, markers and public spend bodies stay on Bitcoin.
    DetachedProofs,
    /// Only a domain-separated commitment and the archive length go on Bitcoin.
    Commitment,
}

pub struct Publication {
    pub on_chain: Vec<u8>,
    pub archive: Vec<u8>,
}

fn proof(env: &mut Envelope) -> Result<&mut Vec<u8>> {
    match env {
        Envelope::SingleSpend { proof, .. } | Envelope::AggBatch { proof, .. } => Ok(proof),
        Envelope::Deposit(_) => bail!("deposit in payment window"),
    }
}

pub(crate) fn anchor(tx: &bitcoin::Transaction) -> bool {
    glyphteck_regtest::read_data(tx)
        .is_ok_and(|bytes| bytes.len() == HEADER && bytes.starts_with(MAGIC))
}

impl Availability {
    fn tag(self) -> u8 {
        match self {
            Self::Full => 0,
            Self::DetachedProofs => 1,
            Self::Commitment => 2,
        }
    }

    /// Split without re-proving or changing any signed spend, memo or verifier.
    pub fn publish(self, window: &PaymentWindow) -> Result<Publication> {
        let wire = window.encode()?;
        if self == Self::Full {
            return Ok(Publication {
                on_chain: wire,
                archive: vec![],
            });
        }
        let mut on_chain = MAGIC.to_vec();
        on_chain.push(self.tag());
        let mut archive = Vec::new();
        let mut bodies = Vec::new();
        match self {
            Self::DetachedProofs => {
                for group in &window.groups {
                    let mut group = group.clone();
                    let p = proof(&mut group)?;
                    ensure!(!p.is_empty(), "missing proof");
                    archive.extend(u32::try_from(p.len())?.to_le_bytes());
                    archive.append(p);
                    bodies.push(group);
                }
            }
            Self::Commitment => archive = wire.clone(),
            Self::Full => unreachable!(),
        }
        on_chain.extend(u32::try_from(archive.len())?.to_le_bytes());
        let digest = hash_domain(b"availability", &[&on_chain, &wire]);
        on_chain.extend(digest);
        if !bodies.is_empty() {
            on_chain.extend(PaymentWindow::new(bodies)?.encode()?);
        }
        Ok(Publication { on_chain, archive })
    }

    pub(crate) fn header(self, on_chain: &[u8]) -> Result<(usize, &[u8])> {
        let (prefix, rest) = on_chain
            .split_at_checked(HEADER)
            .context("missing archive header")?;
        ensure!(
            self != Self::Full && &prefix[..4] == MAGIC && prefix[4] == self.tag(),
            "wrong archive mode"
        );
        ensure!(
            rest.len() <= LIMIT && ((self == Self::Commitment) == rest.is_empty()),
            "unexpected public data"
        );
        let size = u32::from_le_bytes(prefix[5..9].try_into()?) as usize;
        ensure!((1..=LIMIT).contains(&size), "invalid archive size");
        Ok((size, rest))
    }

    /// The witness quote rounds to a public width. The original length
    /// follows from the self-delimiting payment frames. Padding must be zero.
    pub fn unpad(self, bytes: &[u8]) -> Result<&[u8]> {
        let offset = match self {
            Self::Full => 0,
            Self::DetachedProofs => HEADER,
            Self::Commitment => bail!("commitments use exact-length data outputs"),
        };
        let padded = bytes.get(offset..).context("missing framed payments")?;
        ensure!(padded.len() <= LIMIT, "oversized witness data");
        let frames = PaymentWindow::padded(padded)?.encode()?;
        ensure!(padded.starts_with(&frames), "noncanonical payment frames");
        Ok(&bytes[..offset + frames.len()])
    }

    /// Reconstruct and check the commitment. This authenticates bytes only.
    /// Call PaymentWindow::apply on the intended ledger to verify the proof.
    pub fn restore(self, on_chain: &[u8], mut archive: &[u8]) -> Result<PaymentWindow> {
        if self == Self::Full {
            ensure!(
                archive.is_empty() && on_chain.len() <= LIMIT,
                "unexpected archive or window size"
            );
            return PaymentWindow::decode(on_chain);
        }
        let (expected, body) = self.header(on_chain)?;
        ensure!(
            archive.len() == expected,
            "archive unavailable or wrong length"
        );
        let window = if self == Self::Commitment {
            PaymentWindow::decode(archive)?
        } else {
            let mut window = PaymentWindow::decode(body)?;
            for env in &mut window.groups {
                let p = proof(env)?;
                ensure!(p.is_empty(), "proof already present");
                let (n, rest) = archive
                    .split_first_chunk::<4>()
                    .context("missing archived proof")?;
                let len = u32::from_le_bytes(*n) as usize;
                ensure!((1..=MAX_ENVELOPE_BYTES).contains(&len), "wrong proof size");
                let (raw, remaining) =
                    rest.split_at_checked(len).context("short archived proof")?;
                p.extend(raw);
                archive = remaining;
            }
            ensure!(archive.is_empty(), "trailing archived proofs");
            window
        };
        let digest = hash_domain(b"availability", &[&on_chain[..9], &window.encode()?]);
        ensure!(on_chain[9..HEADER] == digest, "archive commitment mismatch");
        Ok(window)
    }

    /// Recover from any two distinct shards. A damaged pair fails closed.
    /// The caller can try another pair against the same confirmed commitment.
    pub fn recover(self, on_chain: &[u8], a: &[u8], b: &[u8]) -> Result<PaymentWindow> {
        let (size, _) = self.header(on_chain)?;
        let width = size.div_ceil(2);
        let (i, x) = a.split_first().context("missing first shard")?;
        let (j, y) = b.split_first().context("missing second shard")?;
        ensure!(
            i != j && *i <= 2 && *j <= 2 && x.len() == width && y.len() == width,
            "wrong archive shards"
        );
        let mut archive = Vec::with_capacity(2 * width);
        for index in [0, 1] {
            if *i == index {
                archive.extend(x);
            } else if *j == index {
                archive.extend(y);
            } else {
                archive.extend(x.iter().zip(y).map(|(a, b)| a ^ b));
            }
        }
        ensure!(
            archive[size..].iter().all(|&v| v == 0),
            "nonzero archive padding"
        );
        self.restore(on_chain, &archive[..size])
    }
}

impl Publication {
    /// Systematic two-data, one-parity storage. Each file begins with its
    /// index. This tolerates one outage and provides no confidentiality.
    pub fn shards(&self) -> Result<[Vec<u8>; 3]> {
        ensure!(
            (1..=LIMIT).contains(&self.archive.len()),
            "no external archive"
        );
        let n = self.archive.len().div_ceil(2);
        let (left, right) = self.archive.split_at(n);
        let mut a = vec![0];
        a.extend(left);
        let mut b = vec![1];
        b.extend(right);
        b.resize(n + 1, 0);
        let mut parity = vec![2];
        parity.extend(left.iter().zip(&b[1..]).map(|(a, b)| a ^ b));
        Ok([a, b, parity])
    }
}
