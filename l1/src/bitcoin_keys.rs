//! BIP86 account zero and separate hardened publication and escrow branches.
use crate::{derive, public, taproot_signer, HARD};
use bip32::XPrv;
use k256::schnorr::SigningKey;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub struct DirectKeys {
    branches: [XPrv; 2],
    inscriptions: XPrv,
    escrow: XPrv,
    publication: Sha256,
}
impl DirectKeys {
    pub fn from_entropy(entropy: &[u8], network: &str, application: &str) -> Option<Self> {
        if entropy.len() != 16 || !crate::bitcoin_inventory::NETWORKS.contains(&network) {
            return None;
        }
        let words = bip39::Mnemonic::from_entropy(entropy).ok()?;
        let seed = Zeroizing::new(words.to_seed_normalized(""));
        Self::open(seed.as_slice(), network, application)
    }
    pub fn open(seed: &[u8], network: &str, application: &str) -> Option<Self> {
        let coin = match network {
            "MAINNET" => 0,
            "REGTEST" => 1,
            _ => return None,
        };
        if seed.len() != 64 || !crate::valid_application(application) {
            return None;
        }
        let root = XPrv::new(seed).ok()?;
        let account = derive(&root, &[86 | HARD, coin | HARD, HARD])?;
        Some(Self {
            branches: [derive(&account, &[0])?, derive(&account, &[1])?],
            inscriptions: derive(&root, &[8797556 | HARD, coin | HARD, HARD])?,
            escrow: derive(&root, &[8797557 | HARD, coin | HARD, HARD])?,
            publication: Sha256::new()
                .chain_update(application.as_bytes())
                .chain_update(b"-bitcoin-publication-key-v1:")
                .chain_update(network.as_bytes())
                .chain_update(b":"),
        })
    }
    fn address(&self, change: u32, index: u32) -> Option<XPrv> {
        if index >= HARD {
            return None;
        }
        derive(self.branches.get(change as usize)?, &[index])
    }
    fn reveal(&self, id: &str) -> Option<XPrv> {
        if !crate::bitcoin_inventory::valid_id(id) {
            return None;
        }
        let operation = crate::bitcoin_data::decode_hex(id.as_bytes()).ok()?;
        // This domain is part of the persisted derivation path for pending reveals.
        let digest = self
            .publication
            .clone()
            .chain_update(&*operation)
            .finalize();
        Self::scoped(&self.inscriptions, &digest)
    }
    fn scoped(branch: &XPrv, digest: &[u8]) -> Option<XPrv> {
        digest
            .as_chunks::<4>()
            .0
            .iter()
            .try_fold(branch.clone(), |key, &chunk| {
                derive(&key, &[u32::from_be_bytes(chunk) | HARD])
            })
    }
    pub(crate) fn escrow_signer(&self, path: &[u8; 32]) -> Option<SigningKey> {
        let key = Self::scoped(&self.escrow, path)?;
        let secret = Zeroizing::new(key.private_key().to_bytes());
        SigningKey::from_bytes(&secret).ok()
    }
    pub fn address_pk(&self, change: u32, index: u32) -> Option<[u8; 33]> {
        Some(public(&self.address(change, index)?))
    }
    fn key(&self, ref_id: Option<&str>, change: u32, index: u32) -> Option<SigningKey> {
        if let Some(id) = ref_id {
            let key = self.reveal(id)?;
            let secret = Zeroizing::new(key.private_key().to_bytes());
            SigningKey::from_bytes(&secret).ok()
        } else {
            taproot_signer(&self.address(change, index)?)
        }
    }
    pub fn reveal_pk(&self, id: &str) -> Option<[u8; 33]> {
        Some(public(&self.reveal(id)?))
    }
    pub fn sign(
        &self,
        change: u32,
        index: u32,
        id: Option<&str>,
        digest: &[u8; 32],
        aux: &[u8; 32],
    ) -> Option<[u8; 64]> {
        self.key(id, change, index)?
            .sign_raw(digest, aux)
            .ok()
            .map(|sig| sig.to_bytes())
    }
}
#[cfg(target_arch = "wasm32")]
mod port {
    use super::*;
    use wasm_bindgen::prelude::*;
    use zeroize::Zeroize;
    #[wasm_bindgen]
    pub struct BitcoinKeys(DirectKeys);
    #[wasm_bindgen]
    impl BitcoinKeys {
        #[wasm_bindgen(constructor)]
        pub fn new(
            entropy: &mut [u8],
            net: &str,
            application: Option<String>,
        ) -> Result<Self, JsError> {
            let keys = DirectKeys::from_entropy(
                entropy,
                net,
                application.as_deref().unwrap_or(crate::DEFAULT_APPLICATION),
            );
            entropy.zeroize();
            keys.map(Self).ok_or_else(|| {
                JsError::new("invalid bitcoin wallet entropy, network or application")
            })
        }
        pub fn address_key(&self, change: u32, index: u32) -> Result<Vec<u8>, JsError> {
            self.0
                .address_pk(change, index)
                .map(|k| k.to_vec())
                .ok_or_else(|| JsError::new("invalid bitcoin address key reference"))
        }
        pub fn reveal_key(&self, id: &str) -> Result<Vec<u8>, JsError> {
            self.0
                .reveal_pk(id)
                .map(|k| k.to_vec())
                .ok_or_else(|| JsError::new("invalid bitcoin publication operation id"))
        }
        pub fn signature(
            &self,
            change: u32,
            index: u32,
            id: Option<String>,
            digest: &[u8],
        ) -> Result<Vec<u8>, JsError> {
            let digest = digest
                .try_into()
                .map_err(|_| JsError::new("invalid bitcoin signing digest"))?;
            let mut aux = Zeroizing::new([0; 32]);
            getrandom::getrandom(aux.as_mut())
                .map_err(|_| JsError::new("bitcoin signer randomness unavailable"))?;
            self.0
                .sign(change, index, id.as_deref(), digest, &aux)
                .map(|signature| signature.to_vec())
                .ok_or_else(|| JsError::new("invalid bitcoin signing key reference"))
        }
    }
}
