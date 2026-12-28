//! Two payment protocols using one generic proof rule on disconnected regtest.
mod chain;
pub mod funded;
mod p2mr;
pub use p2mr::comparison::SignatureRound;
pub mod participant;
pub mod program;
pub mod scale;
pub mod shrincsnet;
mod wallet;
pub use wallet::IncomingView;
