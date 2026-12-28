//! Post-quantum spending and shielded payments on disconnected Bitcoin regtest.
//!
//! Start with [`StockRound::replay`] to verify a public round.
//! [`Receipt`] describes the verified chain and [`Publication`]
//! gives another block reader the exact data to match. Replay needs a local
//! stock Bitcoin Core binary and no wallet secrets or research node.
//!
//! ```no_run
//! use pq_shielded_btc::StockRound;
//!
//! let receipt = StockRound::read("fixtures/regtest.json")?.replay()?;
//! println!("{} private spends", receipt.settlement.transfers);
//! # Ok::<(), anyhow::Error>(())
//! ```
//!
//! The proof, wallet and signer modules are experimental. Use test coins only.

// Protocol identifier shared by the stock wallet, envelope hashes and verifier IDs.
const STOCK_DOMAIN: &[u8] = b"glyphteck/pq-shielded-btc/v2";

pub mod agg;
pub mod availability;
pub use chain::schedule as verifier_schedule;
pub use clearing::PaymentWindow;
mod carrier;
mod chain;
pub mod channel;
mod clearing;
mod exit;
pub use exit::{PendingSettlement, recover_settlement};
mod inclusion;
pub mod index;
mod joint;
pub mod ledger;
pub mod ordering;
mod packing;
pub mod participant;
mod payments;
pub use payments::{PendingBalance, PendingReview, WalletLimits, recover_pending};
mod plan;
pub use carrier::{StockRound, create};
pub use chain::Receipt;
pub use clearing::Settlement;
pub use glyphteck_delivery as memo;
pub use glyphteck_regtest::{self as regtest, Publication};
use plan::Plan;
mod pqsb;
#[cfg(test)]
#[path = "../tests/rounds/recordings.rs"]
mod recordings;
mod settlement;
pub use settlement::{Alternative, FeeQuote, Price, alternatives, quote};
pub mod sha256_hash;
pub mod signet;
pub mod single;
pub mod spend_air;
mod statement;
pub mod trial;
pub mod visibility;
pub mod wallet;
pub mod witness;
