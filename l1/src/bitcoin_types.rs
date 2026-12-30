//! JSON contracts shared by chain admission, funding, and transaction construction.
use crate::bitcoin_read::{valid_hash, Failure, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Structs on this wire are always objects. Serde also accepts positional arrays
/// for a derived struct, so check the representation before deserializing.
pub fn object<'a, T: Deserialize<'a>>(value: &'a Value) -> Option<T> {
    value.as_object()?;
    T::deserialize(value).ok()
}

pub const MAX_SAFE: u64 = (1 << 53) - 1;

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeyRef {
    pub change: u32,
    pub index: u32,
}
impl KeyRef {
    pub fn parse(value: &Value) -> Result<Self> {
        object::<Self>(value)
            .filter(|r| r.change <= 1 && r.index < crate::HARD)
            .ok_or_else(|| Failure::new("invalid bitcoin address key reference"))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Outpoint {
    pub txid: String,
    pub output_index: u32,
}
impl Outpoint {
    pub fn parse(value: &Value) -> Option<Self> {
        object::<Self>(value).filter(|p| valid_hash(&p.txid))
    }
}
impl std::fmt::Display for Outpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.txid, self.output_index)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockRef<'a> {
    pub height: u64,
    pub block_hash: &'a str,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChainIdentity<'a> {
    pub network: &'a str,
    pub genesis_hash: &'a str,
    #[serde(borrow)]
    pub anchor: BlockRef<'a>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentInput {
    #[serde(flatten)]
    pub point: Outpoint,
    pub key_ref: KeyRef,
    pub script: String,
    pub value_sats: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_transaction: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentOutput {
    pub address: String,
    pub script: String,
    pub amount_sats: u64,
    pub change: bool,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Inscription {
    pub inscription_id: String,
    pub offset: u64,
    // null is allowed, but this field must be present.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub content_type: Option<String>,
}
impl Inscription {
    pub fn location(value: &Value, amount: Option<u64>) -> Option<Self> {
        object::<Self>(value).filter(|i| {
            crate::bitcoin_read::inscription(&i.inscription_id).is_some()
                && amount.is_some_and(|n| i.offset < n)
        })
    }
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Classification {
    Unknown,
    InscriptionFree,
    Inscribed,
}

/// These public discriminants are strings. Externally tagged serde enums also
/// accept single-key objects unless the input is explicitly read as a string.
pub fn word<'de, D, T>(de: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    use serde::de::IntoDeserializer;
    T::deserialize(String::deserialize(de)?.into_deserializer())
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Command {
    Wallets,
    SavingsWallet,
    Inventory,
    Address,
    Balance,
    Utxos,
    Inscriptions,
    CreateWallet,
    RenameWallet,
    BurnWallet,
    InspectForDeletion,
    PrepareRetirement,
    CancelRetirement,
    ReleaseRetirement,
    MarkRetirementDispatched,
    PaymentCandidates,
    PaymentPrepare,
    TransferPrepare,
    PaymentSign,
    PaymentVerify,
    RevealPrepare,
    RevealSign,
    RevealVerify,
    RevealFunding,
    EscrowParticipant,
    OfferEscrow,
    AcceptEscrow,
    Escrows,
    Escrow,
    PrepareEscrowFunding,
    FundEscrow,
    PrepareEscrowSettlement,
    ApproveEscrowSettlement,
    SettleEscrow,
    PreparePayment,
    PreparePublication,
    PrepareInscriptionTransfer,
    SendPayment,
    Publish,
    SendInscriptionTransfer,
    Resume,
    Operation,
    Operations,
    CancelOperation,
    CoreBroadcast,
    OrdinalCoverage,
    #[serde(other)]
    Unknown,
}
impl Command {
    pub(crate) fn escrow(self) -> bool {
        matches!(
            self,
            Self::EscrowParticipant
                | Self::OfferEscrow
                | Self::AcceptEscrow
                | Self::Escrows
                | Self::Escrow
                | Self::PrepareEscrowFunding
                | Self::PrepareEscrowSettlement
                | Self::ApproveEscrowSettlement
                | Self::SettleEscrow
        )
    }
    pub fn parse(name: &str) -> Self {
        Self::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(name))
            .expect("string discriminant with an unknown variant")
    }
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Rule {
    AddressSummary,
    CoreAmount,
    CoreAddressSummary,
    CoreUnspentOutput,
    CoreUnspent,
    CoreOutput,
    ProviderIdentity,
    WireHeader,
    WireTransaction,
    FundingOutputs,
    WirePackage,
    ShieldedInvoice,
    Destination,
    TaprootOutput,
    InputCoinbase,
    FeeTarget,
    FeeQuote,
    CoreKnownBroadcast,
    CoreConfirmedBroadcast,
    PublicationLimit,
    PublicationFile,
    PayloadSize,
    KeyAddress,
    PublicationBytes,
    Spends,
    RevealKeyId,
    KeyRef,
    SignerOwner,
    SignerCurrent,
    Checkpoint,
    DestinationAmount,
    OrdinalNetwork,
    Maturity,
    #[serde(other)]
    Unknown,
}
impl Rule {
    pub fn parse(name: &str) -> Self {
        Self::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(name))
            .expect("string discriminant with an unknown variant")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn inscription_content_type_is_required_but_nullable() {
        let mut item = json!({"inscriptionId":format!("{}i0","a".repeat(64)), "offset":0});
        assert!(Inscription::location(&item, Some(1)).is_none());
        item["contentType"] = Value::Null;
        assert!(Inscription::location(&item, Some(1)).is_some());
    }

    #[test]
    fn state_discriminants_reject_object_encodings() {
        #[derive(Deserialize)]
        struct Row {
            #[serde(deserialize_with = "word")]
            state: crate::bitcoin_inventory::State,
        }
        assert!(object::<Row>(&json!({"state":"pending"}))
            .unwrap()
            .state
            .pending());
        assert!(object::<Row>(&json!({"state":{"pending":null}})).is_none());
    }
}
