//! Account proofs authenticate the wallet keys, role-specific consent and
//! payer's deposit reference. The wallet must also sign the actual agreement.
use super::{check_escrow, invalid, read, tip};
use crate::{
    bitcoin_address,
    bitcoin_data::decode_hex,
    bitcoin_discovery::dust_minimum,
    bitcoin_inventory::{self as inv, text, Wallet},
    bitcoin_keys::DirectKeys,
    bitcoin_machine::Host,
    bitcoin_read::{valid_hash, Failure, Result},
    bitcoin_transaction::{hex, MAX_SATS},
    bitcoin_types::ChainIdentity,
};
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(super) fn digest(data: impl Serialize) -> Result<[u8; 32]> {
    Ok(Sha256::digest(serde_json::to_vec(&data).map_err(|_| invalid())?).into())
}

pub(super) fn sign(key: &SigningKey, hash: &[u8; 32]) -> Result<String> {
    let mut aux = Zeroizing::new([0; 32]);
    getrandom::getrandom(aux.as_mut())
        .map_err(|_| Failure::new("escrow signer randomness unavailable"))?;
    key.sign_raw(hash, &aux)
        .map(|s| hex(&s.to_bytes()))
        .map_err(|_| invalid())
}

pub(super) fn verify(pk: &str, hash: &[u8; 32], signature: &str) -> Result<()> {
    let key = decode_hex(pk.as_bytes()).map_err(|_| invalid())?;
    let sig = decode_hex(signature.as_bytes()).map_err(|_| invalid())?;
    check_escrow(
        signature.len() == 128
            && hex(&sig) == signature
            && VerifyingKey::from_slice(&key)
                .and_then(|k| k.verify_raw(hash, &Signature::try_from(sig.as_slice())?))
                .is_ok(),
        "invalid escrow wallet signature",
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Role {
    Payer,
    Payee,
    Arbiter,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Scope {
    pub application: String,
    pub chat_id: String,
    pub network: String,
    pub genesis_hash: String,
    pub anchor_hash: String,
}
impl Scope {
    pub fn attestation(&self, purpose: &str, value: impl Serialize) -> Result<String> {
        Ok(format!(
            "{}.escrow.{purpose}.v1:{}",
            self.application,
            hex(&digest(value)?)
        ))
    }
    pub fn new(application: &str, chat_id: &str, network: &str, w: &Wallet<'_>) -> Result<Self> {
        let c = read::<ChainIdentity>(w.chain(network))?;
        check_escrow(
            crate::valid_application(application) && valid_hash(chat_id) && c.network == network,
            "invalid escrow chat or network",
        )?;
        Ok(Self {
            application: application.into(),
            chat_id: chat_id.into(),
            network: network.into(),
            genesis_hash: c.genesis_hash.into(),
            anchor_hash: c.anchor.block_hash.into(),
        })
    }
    pub fn bound(&self, w: &Wallet<'_>) -> Result<()> {
        check_escrow(
            *self == Self::new(&self.application, &self.chat_id, &self.network, w)?,
            "escrow chain changed",
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    #[serde(rename = "chatPK")]
    chat_pk: String,
    #[serde(rename = "chatSigningPK")]
    signing_pk: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Chat {
    pub application: String,
    chat_id: String,
    #[serde(rename = "selfChatPK")]
    self_chat_pk: String,
    members: Vec<Member>,
}
impl Chat {
    pub async fn load(h: &Host, id: &str) -> Result<Self> {
        check_escrow(valid_hash(id), "canonical chat required for escrow")?;
        let chat: Self = read(&h.call("escrowChat", json!([id])).await)?;
        check_escrow(
            chat.chat_id == id && chat.members.len() >= 2,
            "escrow chat unavailable",
        )?;
        chat.key(&chat.self_chat_pk)?;
        Ok(chat)
    }
    fn key(&self, pk: &str) -> Result<&str> {
        let mut found = self.members.iter().filter(|m| m.chat_pk == pk);
        found
            .next()
            .filter(|m| valid_hash(pk) && valid_hash(&m.signing_pk) && found.next().is_none())
            .map(|m| m.signing_pk.as_str())
            .ok_or_else(|| Failure::coded("bitcoin/escrow", "escrow member unavailable"))
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Participant {
    #[serde(rename = "chatPK")]
    pub chat_pk: String,
    #[serde(rename = "chatSigningPK")]
    signing_pk: String,
    pub key_id: String,
    pub public_key: String,
    pub address: String,
    signature: String,
}

impl Participant {
    fn commitment(&self, scope: &Scope) -> Result<String> {
        scope.attestation(
            "participant",
            (
                scope,
                &self.chat_pk,
                &self.signing_pk,
                &self.key_id,
                &self.public_key,
                &self.address,
            ),
        )
    }
    pub async fn attest(&self, h: &Host, commitment: String) -> Result<String> {
        let signature = h.call("signEscrowProof", json!([commitment])).await;
        let proof = text(&signature);
        self.verify_proof(h, &commitment, proof).await?;
        Ok(proof.to_owned())
    }
    pub async fn verify_proof(&self, h: &Host, commitment: &str, proof: &str) -> Result<()> {
        check_escrow(
            proof_text(proof)
                && h.call(
                    "verifyEscrowProof",
                    json!([self.signing_pk, proof, commitment]),
                )
                .await
                    == true,
            "invalid escrow account proof",
        )
    }
    fn keys(scope: &Scope, w: &Wallet<'_>) -> Result<DirectKeys> {
        scope.bound(w)?;
        let seed = decode_hex(w.entropy.as_bytes()).map_err(|_| invalid())?;
        DirectKeys::from_entropy(&seed, &scope.network, &scope.application).ok_or_else(invalid)
    }
    fn derive(&self, scope: &Scope, keys: &DirectKeys) -> Result<SigningKey> {
        let path = digest((
            "bitcoin.escrow.key.v1",
            scope,
            &self.chat_pk,
            &self.key_id,
            &self.address,
        ))?;
        keys.escrow_signer(&path).ok_or_else(invalid)
    }
    pub fn signer(&self, scope: &Scope, w: &Wallet<'_>) -> Result<SigningKey> {
        let key = self.derive(scope, &Self::keys(scope, w)?)?;
        check_escrow(
            hex(&key.verifying_key().to_bytes()) == self.public_key,
            "escrow wallet key changed",
        )?;
        Ok(key)
    }
    pub async fn issue(h: &Host, w: &Wallet<'_>, scope: &Scope, chat: &Chat) -> Result<Self> {
        let net = &scope.network;
        let index = w.issued[net.as_str()]
            .receive
            .checked_sub(1)
            .ok_or_else(invalid)?;
        let keys = Self::keys(scope, w)?;
        let receive = keys
            .address_pk(0, u32::try_from(index).map_err(|_| invalid())?)
            .ok_or_else(invalid)?;
        let destination = bitcoin_address::receive(net, &json!(hex(&receive)))?;
        let mut participant = Self {
            chat_pk: chat.self_chat_pk.clone(),
            signing_pk: chat.key(&chat.self_chat_pk)?.into(),
            key_id: text(&h.call("randomHex", json!([16])).await).into(),
            public_key: String::new(),
            address: text(&destination["address"]).into(),
            signature: String::new(),
        };
        participant.public_key = hex(&participant.derive(scope, &keys)?.verifying_key().to_bytes());
        drop(keys);
        participant.signature = participant
            .attest(h, participant.commitment(scope)?)
            .await?;
        Ok(participant)
    }
    async fn authenticate(&self, h: &Host, scope: &Scope, chat: &Chat) -> Result<()> {
        check_escrow(
            chat.key(&self.chat_pk)? == self.signing_pk && chat.application == scope.application,
            "escrow participant does not match the authenticated chat",
        )?;
        self.verify_proof(h, &self.commitment(scope)?, &self.signature)
            .await
    }
    fn validate(&self, net: &str) -> Result<()> {
        let dest = bitcoin_address::destination(net, &self.address)?;
        check_escrow(
            dest.kind == "tr"
                && dest.address == self.address
                && inv::valid_id(&self.key_id)
                && valid_hash(&self.chat_pk)
                && valid_hash(&self.signing_pk)
                && valid_hash(&self.public_key)
                && proof_text(&self.signature)
                && VerifyingKey::from_slice(
                    &decode_hex(self.public_key.as_bytes()).map_err(|_| invalid())?,
                )
                .is_ok(),
            "invalid escrow key or payout address",
        )
    }
}

fn proof_text(value: &str) -> bool {
    (1..=8192).contains(&value.len())
        && value.len().is_multiple_of(2)
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Policy {
    pub version: u8,
    pub escrow_id: String,
    pub scope: Scope,
    pub payer: Participant,
    pub payee: Participant,
    pub arbiter: Option<Participant>,
    pub amount_sats: u64,
    pub settlement_fee_sats: u64,
    pub release_height: u32,
    pub refund_height: u32,
    pub terms: String,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Consent {
    pub escrow_id: String,
    #[serde(deserialize_with = "crate::bitcoin_types::word")]
    pub role: Role,
    pub signature: String,
    account_proof: String,
}

impl Policy {
    fn terms_text(&self) -> Result<std::borrow::Cow<'_, str>> {
        // The inventory bridge retains the escaped spelling of JS strings.
        // Sign Unicode text consistently with the native wallet and reject
        // isolated UTF-16 surrogates instead of signing replacement characters.
        #[cfg(target_arch = "wasm32")]
        if self.terms.contains('\\') {
            let plain: String =
                serde_json::from_str(&format!("\"{}\"", self.terms)).map_err(|_| invalid())?;
            return Ok(std::borrow::Cow::Owned(plain));
        }
        Ok(std::borrow::Cow::Borrowed(&self.terms))
    }
    pub fn commitment(&self) -> Result<[u8; 32]> {
        let domain = "bitcoin.escrow.agreement.v1";
        match self.terms_text()? {
            std::borrow::Cow::Borrowed(_) => digest((domain, self)),
            std::borrow::Cow::Owned(terms) => digest((
                domain,
                Self {
                    terms,
                    ..self.clone()
                },
            )),
        }
    }
    pub fn deposit(&self) -> u64 {
        self.amount_sats + self.settlement_fee_sats
    }
    pub fn participants(&self) -> impl Iterator<Item = (Role, &Participant)> {
        [(Role::Payer, &self.payer), (Role::Payee, &self.payee)]
            .into_iter()
            .chain(self.arbiter.as_ref().map(|p| (Role::Arbiter, p)))
    }
    pub fn party(&self, role: Role) -> Result<&Participant> {
        self.participants()
            .find(|(r, _)| *r == role)
            .map(|(_, p)| p)
            .ok_or_else(invalid)
    }
    pub fn validate(&self) -> Result<()> {
        let terms = self.terms_text()?;
        check_escrow(
            self.version == 1
                && inv::valid_id(&self.escrow_id)
                && self.scope.network == super::NETWORK
                && crate::valid_application(&self.scope.application)
                && valid_hash(&self.scope.chat_id)
                && valid_hash(&self.scope.genesis_hash)
                && valid_hash(&self.scope.anchor_hash)
                && self.amount_sats >= dust_minimum("tr")?
                && (200..=MAX_SATS).contains(&self.settlement_fee_sats)
                && self.amount_sats <= MAX_SATS - self.settlement_fee_sats
                && self.release_height < self.refund_height
                && self.refund_height < 500_000_000
                && !terms.trim().is_empty()
                && terms.len() <= 4096,
            "invalid escrow amount, fee, heights or terms",
        )?;
        for (role, party) in self.participants() {
            party.validate(&self.scope.network)?;
            check_escrow(
                self.participants().all(|(other, p)| {
                    other == role
                        || (party.chat_pk != p.chat_pk
                            && party.signing_pk != p.signing_pk
                            && party.key_id != p.key_id
                            && party.public_key != p.public_key
                            && party.address != p.address)
                }),
                "escrow requires distinct participants",
            )?;
        }
        Ok(())
    }
    pub async fn authenticate(&self, h: &Host) -> Result<Role> {
        self.validate()?;
        let chat = Chat::load(h, &self.scope.chat_id).await?;
        let mut local = None;
        for (role, p) in self.participants() {
            p.authenticate(h, &self.scope, &chat).await?;
            if p.chat_pk == chat.self_chat_pk {
                local = Some(role);
            }
        }
        self.open_at(tip(h).await?)?;
        local
            .ok_or_else(|| Failure::coded("bitcoin/escrow", "account is not an escrow participant"))
    }
    pub fn open_at(&self, height: u32) -> Result<()> {
        check_escrow(
            height.saturating_add(1) < self.refund_height,
            "escrow funding window closed",
        )
    }
    fn consent_commitment(&self, role: Role, signature: &str) -> Result<String> {
        self.scope
            .attestation("consent", (self.commitment()?, role, signature))
    }
    pub async fn consent(&self, h: &Host, w: &Wallet<'_>, role: Role) -> Result<Consent> {
        let party = self.party(role)?;
        let signature = sign(&party.signer(&self.scope, w)?, &self.commitment()?)?;
        let account_proof = party
            .attest(h, self.consent_commitment(role, &signature)?)
            .await?;
        Ok(Consent {
            escrow_id: self.escrow_id.clone(),
            role,
            signature,
            account_proof,
        })
    }
    pub async fn verify_consent_proof(&self, h: &Host, consent: &Consent) -> Result<()> {
        self.party(consent.role)?
            .verify_proof(
                h,
                &self.consent_commitment(consent.role, &consent.signature)?,
                &consent.account_proof,
            )
            .await
    }
    pub fn verify_consent(&self, consent: &Consent) -> Result<()> {
        check_escrow(
            consent.escrow_id == self.escrow_id && proof_text(&consent.account_proof),
            "escrow acceptance belongs to a different agreement",
        )?;
        verify(
            &self.party(consent.role)?.public_key,
            &self.commitment()?,
            &consent.signature,
        )
    }
}
