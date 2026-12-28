//! The owner may separately disclose spend markers for all current receipts.
//! A grant reveals which receipts were spent. Authenticate it as well as
//! encrypting it. The viewer cannot independently derive the associations.

use crate::{ReceivedNote, recovery::Backup};
use anyhow::{Context, Result, ensure};
use zeroize::Zeroizing;

#[derive(Debug, PartialEq, Eq)]
pub struct TrackedBalance {
    pub unspent_note_sats: u64,
    pub unspent_notes: usize,
    pub spent_notes: usize,
}

/// Each application supplies its native position width, prefix binding,
/// and the markers in exactly the same order as its positive receipts.
pub fn issue<const N: usize>(
    version: &[u8; 4],
    end: [u8; N],
    binding: [u8; 32],
    markers: impl ExactSizeIterator<Item = [u8; 32]>,
) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(4 + N + 32 + markers.len() * 32));
    bytes.extend(version);
    bytes.extend(end);
    bytes.extend(binding);
    for marker in markers {
        bytes.extend(marker);
    }
    bytes
}

/// Read the complete grant against this history, including later spends.
/// The scope check must reject a replaced prefix or any new receipt.
pub fn balance<const N: usize>(
    grant: &Backup,
    version: &[u8; 4],
    receipts: &[ReceivedNote],
    scope: impl FnOnce([u8; N]) -> Result<[u8; 32]>,
    used: impl Fn(&[u8; 32]) -> bool,
) -> Result<TrackedBalance> {
    let bytes = grant.reopen()?.recover()?;
    let raw = bytes
        .strip_prefix(version)
        .context("wrong tracking grant")?;
    let (end, rest) = raw.split_first_chunk::<N>().context("missing prefix")?;
    let (binding, markers) = rest.split_first_chunk::<32>().context("missing scope")?;
    let (markers, tail) = markers.as_chunks::<32>();
    ensure!(
        tail.is_empty() && markers.len() == receipts.len(),
        "incomplete tracking grant"
    );
    ensure!(*binding == scope(*end)?, "stale or foreign tracking grant");
    let mut summary = TrackedBalance {
        unspent_note_sats: 0,
        unspent_notes: 0,
        spent_notes: 0,
    };
    for (r, marker) in receipts.iter().zip(markers) {
        if used(marker) {
            summary.spent_notes += 1;
        } else {
            summary.unspent_notes += 1;
            summary.unspent_note_sats = summary
                .unspent_note_sats
                .checked_add(r.opening.value)
                .context("balance overflow")?;
        }
    }
    Ok(summary)
}
