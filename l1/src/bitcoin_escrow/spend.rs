//! One script-only Taproot output per accepted policy. No operator key,
//! change output, arbitrary destination, or caller-supplied signing digest.
use super::{
    agreement::{sign, verify, Policy, Role},
    check_escrow, invalid,
};
use crate::{
    bitcoin_address,
    bitcoin_data::decode_hex,
    bitcoin_read::Result,
    bitcoin_transaction::{hex, script_commit, SignedTx},
};
use bitcoin::{
    absolute,
    consensus::encode::serialize_hex,
    hashes::Hash,
    opcodes::all::{
        OP_CHECKSIG, OP_CHECKSIGADD, OP_CLTV, OP_DROP, OP_ELSE, OP_ENDIF, OP_IF, OP_NUMEQUAL,
    },
    script::Builder,
    sighash::{Prevouts, SighashCache},
    taproot::{LeafVersion, TapLeafHash},
    transaction::Version,
    Amount, OutPoint, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut, Witness,
};
use k256::schnorr::SigningKey;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Action {
    Release,
    Refund,
    Timeout,
}

impl Action {
    pub fn height(self, policy: &Policy) -> u32 {
        match self {
            Self::Timeout => policy.refund_height,
            Self::Release | Self::Refund => policy.release_height,
        }
    }
    pub fn destination(self, policy: &Policy) -> &str {
        match self {
            Self::Release => &policy.payee.address,
            Self::Refund | Self::Timeout => &policy.payer.address,
        }
    }
    pub fn admit(self, policy: &Policy, role: Role, height: u32) -> Result<()> {
        check_escrow(
            match self {
                Self::Timeout => role == Role::Payer && height >= policy.refund_height,
                Self::Release | Self::Refund => {
                    height >= policy.release_height && height < policy.refund_height
                }
            },
            "escrow action unavailable for this signer or block height",
        )
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Approval {
    pub escrow_id: String,
    #[serde(deserialize_with = "crate::bitcoin_types::word")]
    pub role: Role,
    #[serde(deserialize_with = "crate::bitcoin_types::word")]
    pub action: Action,
    pub txid: String,
    pub signature: String,
}

pub(super) struct Deposit {
    pub address: String,
    pub output: TxOut,
    script: ScriptBuf,
    control: Vec<u8>,
}

fn key(public: &str) -> Result<[u8; 32]> {
    decode_hex(public.as_bytes())
        .map_err(|_| invalid())?
        .as_slice()
        .try_into()
        .map_err(|_| invalid())
}
fn after(script: Builder, height: u32) -> Builder {
    if height == 0 {
        script
    } else {
        script
            .push_int(i64::from(height))
            .push_opcode(OP_CLTV)
            .push_opcode(OP_DROP)
    }
}

impl Deposit {
    pub fn new(policy: &Policy) -> Result<Self> {
        policy.validate()?;
        // The salted commitment binds the entire private agreement. The
        // witness reveals only this hash, the signing keys and the heights.
        let mut script = after(
            Builder::new()
                .push_slice(policy.commitment()?)
                .push_opcode(OP_DROP)
                .push_opcode(OP_IF),
            policy.release_height,
        );
        for (role, p) in policy.participants() {
            script = script
                .push_slice(key(&p.public_key)?)
                .push_opcode(if role == Role::Payer {
                    OP_CHECKSIG
                } else {
                    OP_CHECKSIGADD
                });
        }
        let script = after(
            script
                .push_int(2)
                .push_opcode(OP_NUMEQUAL)
                .push_opcode(OP_ELSE),
            policy.refund_height,
        )
        .push_slice(key(&policy.payer.public_key)?)
        .push_opcode(OP_CHECKSIG)
        .push_opcode(OP_ENDIF)
        .into_script();
        let (script_pubkey, control) = script_commit(script.as_bytes())?;
        let address = bitcoin_address::encode(&policy.scope.network, &script_pubkey)?;
        let output = TxOut {
            value: Amount::from_sat(policy.deposit()),
            script_pubkey: ScriptBuf::from_hex(&script_pubkey).map_err(|_| invalid())?,
        };
        Ok(Self {
            address,
            output,
            script,
            control,
        })
    }
}

pub(super) struct Spend<'a> {
    policy: &'a Policy,
    deposit: Deposit,
    action: Action,
    transaction: Transaction,
    pub txid: String,
    sighash: [u8; 32],
}
impl<'a> Spend<'a> {
    pub fn new(policy: &'a Policy, funding_txid: &str, action: Action) -> Result<Self> {
        let deposit = Deposit::new(policy)?;
        let destination =
            bitcoin_address::destination(&policy.scope.network, action.destination(policy))?;
        let transaction = Transaction {
            version: Version::TWO,
            lock_time: absolute::LockTime::from_height(action.height(policy))
                .map_err(|_| invalid())?,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: funding_txid.parse().map_err(|_| invalid())?,
                    vout: 0,
                },
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(policy.amount_sats),
                script_pubkey: ScriptBuf::from_hex(&destination.script).map_err(|_| invalid())?,
            }],
        };
        let leaf = TapLeafHash::from_script(&deposit.script, LeafVersion::TapScript);
        let sighash = SighashCache::new(&transaction)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(std::slice::from_ref(&deposit.output)),
                leaf,
                TapSighashType::Default,
            )
            .map_err(|_| invalid())?
            .to_byte_array();
        let txid = transaction.compute_txid().to_string();
        Ok(Self {
            policy,
            deposit,
            action,
            transaction,
            txid,
            sighash,
        })
    }
    pub fn approve(&self, role: Role, signer: &SigningKey) -> Result<Approval> {
        let approval = Approval {
            escrow_id: self.policy.escrow_id.clone(),
            role,
            action: self.action,
            txid: self.txid.clone(),
            signature: sign(signer, &self.sighash)?,
        };
        self.verify(&approval)?;
        Ok(approval)
    }
    pub fn verify(&self, approval: &Approval) -> Result<()> {
        check_escrow(
            approval.escrow_id == self.policy.escrow_id
                && approval.action == self.action
                && approval.txid == self.txid
                && (self.action != Action::Timeout || approval.role == Role::Payer),
            "escrow approval differs from the settlement",
        )?;
        verify(
            &self.policy.party(approval.role)?.public_key,
            &self.sighash,
            &approval.signature,
        )
    }
    pub fn finalize(mut self, own: &Approval, peer: Option<&Approval>) -> Result<SignedTx> {
        self.verify(own)?;
        let mut stack = Vec::new();
        if self.action == Action::Timeout {
            check_escrow(peer.is_none(), "timeout requires only the payer")?;
            stack.push(
                decode_hex(own.signature.as_bytes())
                    .map_err(|_| invalid())?
                    .to_vec(),
            );
            stack.push(Vec::new());
        } else {
            let peer = peer.ok_or_else(|| super::error("a second escrow approval is required"))?;
            self.verify(peer)?;
            check_escrow(own.role != peer.role, "duplicate escrow approval")?;
            for (role, _) in self.policy.participants() {
                let sig = [own, peer].into_iter().find(|a| a.role == role);
                stack.push(match sig {
                    Some(a) => decode_hex(a.signature.as_bytes())
                        .map_err(|_| invalid())?
                        .to_vec(),
                    None => Vec::new(),
                });
            }
            // CHECKSIG consumes the topmost signature first. An absent
            // third signature must be an empty vector under BIP342.
            stack.reverse();
            stack.push(vec![1]);
        }
        stack.push(self.deposit.script.into_bytes());
        stack.push(self.deposit.control);
        self.transaction.input[0].witness = Witness::from_slice(&stack);
        Ok(SignedTx {
            txid: self.txid,
            hex: serialize_hex(&self.transaction),
        })
    }
    // Never infer a release from a remote status or even an unwitnessed
    // txid. Rebuild and compare the complete spend using the observed keys.
    pub fn recognizes(self, observed: &Transaction) -> Result<bool> {
        if observed.compute_txid().to_string() != self.txid {
            return Ok(false);
        }
        let witness = &observed.input.first().ok_or_else(invalid)?.witness;
        let mut signatures = Vec::new();
        let roles: Vec<_> = self
            .policy
            .participants()
            .map(|(r, _)| r)
            .take(if self.action == Action::Timeout { 1 } else { 3 })
            .collect();
        if witness.len() != roles.len() + 3 {
            return Ok(false);
        }
        for (role, bytes) in roles.into_iter().rev().zip(witness.iter()) {
            if !bytes.is_empty() {
                signatures.push(Approval {
                    escrow_id: self.policy.escrow_id.clone(),
                    role,
                    action: self.action,
                    txid: self.txid.clone(),
                    signature: hex(bytes),
                });
            }
        }
        let expected = match signatures.as_slice() {
            [own] if self.action == Action::Timeout => self.finalize(own, None),
            [a, b] if self.action != Action::Timeout => self.finalize(a, Some(b)),
            _ => return Ok(false),
        };
        Ok(expected.is_ok_and(|tx| tx.hex == serialize_hex(observed)))
    }
}
