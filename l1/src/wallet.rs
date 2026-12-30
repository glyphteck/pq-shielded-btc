//! Native direct bitcoin wallet. Each Session command suspends only for
//! versioned ciphertext or public provider observations. Wallet resolves
//! the same requests synchronously with Storage and Chain.
mod chain;
pub mod esplora;
mod host;
mod io;
mod storage;

pub use crate::bitcoin_inventory::State;
pub use crate::bitcoin_read::{Failure, Result};
pub use crate::bitcoin_types::{Classification, Inscription, KeyRef, Outpoint};
pub use chain::{Activity, Chain, Checkpoint, Coin, Output, Spend, Status};
pub use io::{Effect, Reply, Task, Wallet};
pub use storage::{Record, Reference, Storage, Write};

use crate::{bitcoin_store::Store, bitcoin_transaction::hex, bitcoin_types::Command};
pub use bitcoin::Network;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::rc::Rc;

/// The wallet ID identifies a pair of independent mainnet and regtest branches.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletInfo {
    pub id: String,
    pub name: String,
    pub created_at: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiveAddress {
    pub address: String,
    pub script: String,
    pub public_key: String,
    pub key_ref: KeyRef,
}

// Decimal strings on the shared wire preserve totals above JS safe integers.
fn sats<'de, D: serde::Deserializer<'de>>(value: D) -> std::result::Result<u128, D::Error> {
    String::deserialize(value)?
        .parse()
        .map_err(serde::de::Error::custom)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Balance {
    pub wallet_id: String,
    pub network: String,
    #[serde(rename = "walletPK")]
    pub wallet_pk: String,
    #[serde(deserialize_with = "sats")]
    pub owned_sats: u128,
    #[serde(deserialize_with = "sats")]
    pub confirmed_sats: u128,
    #[serde(deserialize_with = "sats")]
    pub pending_sats: u128,
    #[serde(deserialize_with = "sats")]
    pub available_sats: u128,
    #[serde(deserialize_with = "sats")]
    pub protected_sats: u128,
    #[serde(deserialize_with = "sats")]
    pub unknown_sats: u128,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Inventory {
    pub balance: Balance,
    pub utxos: Vec<Utxo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Inscriptions {
    pub items: Vec<LocatedInscription>,
    pub complete: bool,
    pub unknown_outpoints: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocatedInscription {
    #[serde(flatten)]
    pub point: Outpoint,
    pub inscription_id: String,
    pub offset: u64,
    pub content_type: Option<String>,
    pub co_located_inscription_ids: Vec<String>,
    pub address: String,
    pub value_sats: u64,
    pub confirmed: bool,
    pub mature: bool,
    pub reserved: bool,
    pub transferable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Utxo {
    #[serde(flatten)]
    pub point: Outpoint,
    pub value_sats: u64,
    pub address: String,
    pub key_ref: KeyRef,
    pub confirmed: bool,
    pub mature: bool,
    pub reserved: bool,
    pub asset_classification: Classification,
    pub inscriptions: Vec<Inscription>,
    pub spendable_as_bitcoin: bool,
}

/// Only explicitly approved sources can fund a spend. For an inscription
/// transfer, these are fee inputs and must exclude the inscription itself.
pub struct Funding<'a> {
    pub outpoints: &'a [Outpoint],
    pub sats_per_vbyte: f64,
    pub max_fee_sats: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewedInput {
    #[serde(flatten)]
    pub point: Outpoint,
    pub value_sats: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct File {
    pub hash: String,
    pub size: usize,
    pub content_type: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all_fields = "camelCase")]
pub enum Asset {
    #[serde(rename = "bitcoin-payment")]
    Payment,
    // A paired chat host can leave recoverable deposit operations here.
    // A plain chain provider cannot authenticate a counterparty.
    #[serde(rename = "bitcoin-escrow-funding")]
    EscrowFunding,
    #[serde(rename = "bitcoin-publication")]
    Publication {
        file: File,
        commit_fee_sats: u64,
        reveal_fee_sats: u64,
        postage_sats: u64,
    },
    #[serde(rename = "bitcoin-inscription-transfer")]
    Transfer {
        inscription_id: String,
        inscriptions: Vec<Inscription>,
        postage_sats: u64,
        topup_sats: u64,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Terms {
    pub operation_id: String,
    pub wallet_id: String,
    pub network: String,
    pub expires_at: u64,
    pub fee_rate: f64,
    pub destination: String,
    pub amount_sats: u64,
    pub fee_sats: u64,
    pub total_debit_sats: u64,
    pub inputs: Vec<ReviewedInput>,
    #[serde(flatten)]
    pub asset: Asset,
}

/// The exact journal entry is the approval token. Never reconstruct it from
/// displayed amounts. Preserve every field when sending or reopening a review.
#[derive(Deserialize)]
#[serde(try_from = "Value")]
pub struct Review {
    wire: Value,
    terms: Terms,
}

impl TryFrom<Value> for Review {
    type Error = serde_json::Error;
    fn try_from(wire: Value) -> std::result::Result<Self, Self::Error> {
        let terms = Terms::deserialize(&wire)?;
        Ok(Self { wire, terms })
    }
}

impl Serialize for Review {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.wire.serialize(serializer)
    }
}

impl Review {
    pub fn terms(&self) -> &Terms {
        &self.terms
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    pub txid: String,
    pub fee_sats: u64,
    pub confirmed: bool,
    pub height: Option<u32>,
    pub block_hash: Option<String>,
    pub commit_txid: Option<String>,
    pub inscription_id: Option<String>,
    pub inscription_outpoint: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictProof {
    pub source_outpoint: Outpoint,
    pub spending_txid: String,
    pub height: u32,
    pub block_hash: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Operation {
    pub operation_id: String,
    pub state: State,
    pub review: Review,
    pub receipt: Option<Receipt>,
    pub conflict_proof: Option<ConflictProof>,
}

/// An authenticated view of the entire account, including both networks.
/// Only an empty, settled, unchanged view can be retired.
#[derive(Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Inspection {
    pub has_funds: bool,
    pub revision: u64,
    wallets: Vec<RetirementWallet>,
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RetirementWallet {
    id: String,
    network: String,
    #[serde(rename = "walletPK")]
    wallet_pk: String,
    balance_sats: String,
}

/// A single open account and network. The store's observed revision is shared
/// by all tasks. Serialize tasks for this account and drop them on retirement.
#[derive(Clone)]
pub struct Session {
    namespace: String,
    network: &'static str,
    store: Rc<Store>,
}

impl Session {
    /// Keep the application label and namespace stable across restarts.
    /// Opening the session derives storage keys and performs no I/O.
    pub fn open(
        master: &[u8; 32],
        application: &str,
        namespace: &str,
        network: Network,
    ) -> Result<Self> {
        let network = match network {
            Network::Bitcoin => "MAINNET",
            Network::Regtest => "REGTEST",
            _ => return Err(Failure::new("unsupported bitcoin wallet network")),
        };
        Ok(Self {
            namespace: namespace.to_owned(),
            network,
            store: Store::new(master, namespace, 1 << 20, application)?,
        })
    }

    /// Look up the explicitly designated savings wallet. Creation is part of
    /// the same conditional manifest update that assigns the role.
    pub fn savings_wallet(&self, create: bool) -> Task<Option<WalletInfo>> {
        self.command(Command::SavingsWallet, json!({"create": create}))
    }

    pub fn inventory(&self, wallet_id: &str) -> Task<Inventory> {
        self.command(
            Command::Inventory,
            json!({"walletId": wallet_id, "network": self.network}),
        )
    }

    pub fn create(&self, name: &str) -> Task<WalletInfo> {
        self.command(Command::CreateWallet, json!({"name": name}))
    }

    pub fn wallets(&self) -> Task<Vec<WalletInfo>> {
        self.command(Command::Wallets, json!({}))
    }

    pub fn rename(&self, wallet_id: &str, name: &str) -> Task<WalletInfo> {
        self.command(
            Command::RenameWallet,
            json!({"walletId": wallet_id, "name":name}),
        )
    }

    /// Only indexed, mature, unreserved ordinary outputs count as available.
    pub fn balance(&self, wallet_id: &str) -> Task<Balance> {
        self.command(
            Command::Balance,
            json!({"walletId": wallet_id, "network": self.network}),
        )
    }

    /// A partial index is explicit, even when the returned list is empty.
    pub fn inscriptions(&self, wallet_id: &str) -> Task<Inscriptions> {
        self.command(
            Command::Inscriptions,
            json!({"walletId": wallet_id, "network": self.network}),
        )
    }

    /// Reserve a fresh receive index before returning the address.
    pub fn address(&self, wallet_id: &str) -> Task<ReceiveAddress> {
        self.command(
            Command::Address,
            json!({"walletId": wallet_id, "network": self.network}),
        )
    }

    pub fn utxos(&self, wallet_id: &str) -> Task<Vec<Utxo>> {
        self.command(
            Command::Utxos,
            json!({"walletId": wallet_id, "network": self.network}),
        )
    }

    fn prepare(
        &self,
        command: Command,
        wallet_id: &str,
        funding: Funding<'_>,
        mut request: Value,
    ) -> Task<Review> {
        let sources = if command == Command::PrepareInscriptionTransfer {
            "feeOutpoints"
        } else {
            "outpoints"
        };
        request[sources] = json!(funding
            .outpoints
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>());
        request["walletId"] = wallet_id.into();
        request["network"] = self.network.into();
        let rate = funding.sats_per_vbyte;
        // Match the wire used by JavaScript for integer and fractional rates.
        request["feeRate"] =
            if rate.fract() == 0.0 && rate >= 0.0 && rate <= 9_007_199_254_740_991.0 {
                (rate as u64).into()
            } else {
                rate.into()
            };
        request["maxFeeSats"] = funding.max_fee_sats.into();
        self.command(command, json!({"request": request}))
    }

    /// Use one fresh reference per draft. If preparation is interrupted,
    /// look up that reference in the scoped journal before resubmitting it.
    pub fn prepare_payment(
        &self,
        wallet_id: &str,
        operation_id: [u8; 16],
        funding: Funding<'_>,
        destination: &str,
        amount_sats: u64,
    ) -> Task<Review> {
        self.prepare(
            Command::PreparePayment,
            wallet_id,
            funding,
            json!({
                "operationId": hex(&operation_id),
                "destination": destination,
                "amountSats": amount_sats
            }),
        )
    }

    pub fn prepare_publication(
        &self,
        wallet_id: &str,
        funding: Funding<'_>,
        recipient: &str,
        data: &[u8],
        content_type: &str,
        postage_sats: u64,
    ) -> Result<Task<Review>> {
        crate::bitcoin_inventory::rule("payloadSize", json!(data.len()))?;
        Ok(self.prepare(Command::PreparePublication, wallet_id, funding,
            json!({"recipientAddress": recipient, "dataHex": hex(data), "contentType": content_type, "postageSats": postage_sats})))
    }

    pub fn prepare_transfer(
        &self,
        wallet_id: &str,
        funding: Funding<'_>,
        inscription_id: &str,
        destination: &str,
    ) -> Task<Review> {
        self.prepare(
            Command::PrepareInscriptionTransfer,
            wallet_id,
            funding,
            json!({"destination": destination, "inscriptionId": inscription_id}),
        )
    }

    /// Supply only a review that the owner has approved. After an interrupted
    /// submission inspect the operation by ID before taking further action.
    pub fn send(&self, approved: &Review, wallet_id: Option<&str>) -> Result<Task<Operation>> {
        let command = match &approved.terms.asset {
            Asset::Payment => Command::SendPayment,
            Asset::EscrowFunding => {
                return Err(Failure::coded(
                    "bitcoin/escrow",
                    "fund the reviewed escrow from its authenticated chat wallet",
                ))
            }
            Asset::Publication { .. } => Command::Publish,
            Asset::Transfer { .. } => Command::SendInscriptionTransfer,
        };
        Ok(self.command(command, self.scoped(json!({"review": approved}), wallet_id)))
    }

    fn scoped(&self, mut request: Value, wallet_id: Option<&str>) -> Value {
        request["network"] = self.network.into();
        if let Some(id) = wallet_id {
            request["walletId"] = id.into();
        }
        request
    }

    pub fn operations(&self, wallet_id: Option<&str>) -> Task<Vec<Operation>> {
        let session = self.clone();
        let wallet_id = wallet_id.map(str::to_owned);
        Task::new(move |io| async move {
            if wallet_id.as_ref().is_some_and(|id| id.trim().is_empty()) {
                return Err(Failure::coded("bitcoin/wallet", "payment wallet required"));
            }
            let request = session.scoped(json!({}), wallet_id.as_deref());
            let driver = io::Driver { session, io };
            let rows = driver.drive(Command::Operations, request).await?;
            let mut operations: Vec<Operation> = host::decode(rows)?;
            if wallet_id.is_some() {
                operations.retain(|op| matches!(op.review.terms().asset, Asset::Payment));
            }
            Ok(operations)
        })
    }

    pub fn operation(&self, id: &str, wallet_id: Option<&str>) -> Task<Operation> {
        self.command(
            Command::Operation,
            self.scoped(json!({"operationId": id}), wallet_id),
        )
    }

    pub fn cancel(&self, id: &str, wallet_id: Option<&str>) -> Task<Operation> {
        self.command(
            Command::CancelOperation,
            self.scoped(json!({"operationId": id}), wallet_id),
        )
    }

    /// Reconcile or relay the original signed bytes. Never authorizes a new spend.
    pub fn resume(&self, id: &str, wallet_id: Option<&str>) -> Task<Operation> {
        self.command(
            Command::Resume,
            self.scoped(json!({"operationId": id}), wallet_id),
        )
    }
}
