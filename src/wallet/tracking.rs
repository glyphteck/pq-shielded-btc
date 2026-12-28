//! An owner may separately reveal the spend markers of notes already
//! received. Keep the grant secret: it links receipts to their later spends.
//! A history-only viewer still cannot learn spent status. These counts are
//! conditional note balances and do not imply a confirmed bitcoin payout.

use super::{IncomingView, Wallet};
use crate::{
    ledger::{Ledger, hash_domain},
    memo::{ReceivedNote, recovery::Backup},
    sha256_hash::{Digest, nullifier},
};
use anyhow::{Result, ensure};
use glyphteck_delivery::tracking;
pub use tracking::TrackedBalance;
use zeroize::Zeroizing;

const VERSION: &[u8; 4] = b"gsm1";

// Bind the grant to a specific prefix and the complete ordered set of
// readable commitments. The receiving wallet must trust the grant's owner
// for the secret marker associations, which the viewing key cannot derive.
fn scope(
    view: &IncomingView,
    ledger: &Ledger,
    end: u32,
    receipts: &[ReceivedNote],
) -> Result<Digest> {
    let root = ledger.tree().root_at(end)?;
    let mut notes = Zeroizing::new(Vec::with_capacity(receipts.len() * 40));
    for r in receipts {
        ensure!(r.position < u64::from(end), "new receipt needs a new grant");
        notes.extend(r.position.to_le_bytes());
        notes.extend(r.commitment);
    }
    Ok(hash_domain(
        b"marker-grant",
        &[&view.owner, &end.to_le_bytes(), &root, &notes],
    ))
}

impl Wallet {
    /// For authenticated, confidential handoff to a trusted viewer who
    /// already has this wallet's incoming key. Contains no spend key.
    pub fn export_tracking(&self, ledger: &Ledger) -> Result<Zeroizing<Vec<u8>>> {
        let view = self.incoming_view();
        let receipts = view.history(ledger)?;
        let end = ledger.tree().len();
        let key = Zeroizing::new(self.sk());
        Ok(tracking::issue(
            VERSION,
            end.to_le_bytes(),
            scope(&view, ledger, end, &receipts)?,
            receipts.iter().map(|r| nullifier(&r.commitment, &key)),
        ))
    }
}

impl IncomingView {
    /// Reopen a trusted encrypted grant and compare its markers with the
    /// live ledger. Refuse partial coverage or a replaced history.
    pub fn tracked_balance(&self, ledger: &Ledger, grant: &Backup) -> Result<TrackedBalance> {
        let receipts = self.history(ledger)?;
        tracking::balance(
            grant,
            VERSION,
            &receipts,
            |end| scope(self, ledger, u32::from_le_bytes(end), &receipts),
            |marker| ledger.is_spent(marker),
        )
    }
}
