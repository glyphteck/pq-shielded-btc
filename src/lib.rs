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
//! println!("{} private transfers", receipt.settlement.transfers);
//! # Ok::<(), anyhow::Error>(())
//! ```
//!
//! The proof, wallet and signer modules are experimental. Use test coins only.

// Protocol identifier shared by the stock wallet, envelope hashes and verifier IDs.
const STOCK_DOMAIN: &[u8] = b"glyphteck/pq-shielded-btc/v1";

pub mod agg;
mod carrier;
mod chain;
mod clearing;
mod joint;
pub mod ledger;
pub mod participant;
mod payments;
mod plan;
pub use carrier::{StockRound, create};
pub use chain::Receipt;
pub use clearing::Settlement;
pub use glyphteck_delivery as memo;
pub use glyphteck_regtest::{self as regtest, Publication};
use plan::Plan;
mod pqsb;
mod settlement;
pub mod sha256_hash;
pub mod single;
pub mod spend_air;
pub mod wallet;
