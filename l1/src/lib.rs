//! Bitcoin layer one. Native and WebAssembly clients share the same wallet,
//! transaction, inventory and recovery rules. Hosts supply storage and chain I/O.
pub use glyphteck_effects as effects;
#[cfg(not(target_arch = "wasm32"))]
pub mod wallet;

pub mod bitcoin_address;
pub mod bitcoin_data;
pub mod bitcoin_discovery;
mod bitcoin_inventory;
#[cfg(target_arch = "wasm32")]
mod bitcoin_inventory_port;
pub mod bitcoin_invoice;
pub mod bitcoin_machine;
pub mod bitcoin_types;
pub use bitcoin_inventory::rule as bitcoin_inventory_rule;
mod bitcoin_escrow;
mod bitcoin_funding;
mod bitcoin_journal;
#[cfg(target_arch = "wasm32")]
mod bitcoin_js;
pub mod bitcoin_keys;
mod bitcoin_ordinals;
mod bitcoin_payment;
#[cfg(target_arch = "wasm32")]
mod bitcoin_port;
#[cfg(target_arch = "wasm32")]
mod bitcoin_projection;
mod bitcoin_provider;
mod bitcoin_publication;
pub mod bitcoin_read;
mod bitcoin_retirement;
mod bitcoin_script;
#[cfg(target_arch = "wasm32")]
mod bitcoin_sdk;
pub mod bitcoin_store;
pub mod bitcoin_transaction;
pub mod bitcoin_uri;
pub mod bitcoin_vault;
pub mod bitcoin_wire;

use bip32::{ChildNumber, XPrv};
use k256::schnorr;
use zeroize::Zeroizing;

/// Stable application label for object locators and inscription keys.
/// An integration must keep the same label for the lifetime of its backups.
pub const DEFAULT_APPLICATION: &str = "glyphteck";

fn valid_application(name: &str) -> bool {
    !name.is_empty() && name.trim() == name && !name.chars().any(char::is_control)
}

pub const HARD: u32 = 1 << 31;
pub fn derive(key: &XPrv, path: &[u32]) -> Option<XPrv> {
    path.iter().try_fold(key.clone(), |key, index| {
        key.derive_child(ChildNumber(*index)).ok()
    })
}
pub fn public(key: &XPrv) -> [u8; 33] {
    key.private_key()
        .verifying_key()
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .expect("compressed key")
}

pub fn taproot_signer(key: &XPrv) -> Option<schnorr::SigningKey> {
    let pubkey = public(key);
    let tweak = bitcoin_transaction::tweak(&pubkey[1..], &[])?;
    let scalar = Zeroizing::new(*key.private_key().as_nonzero_scalar().as_ref());
    let tweaked = Zeroizing::new((if pubkey[0] == 3 { -*scalar } else { *scalar }) + tweak);
    let secret = Zeroizing::new(tweaked.to_bytes());
    schnorr::SigningKey::from_bytes(&secret).ok()
}
