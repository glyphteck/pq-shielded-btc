use super::{
    agreement::{Participant, Policy, Role, Scope},
    read,
    spend::{Action, Deposit, Spend},
};
use crate::{
    bitcoin_address, bitcoin_data::decode_hex, bitcoin_keys::DirectKeys, bitcoin_transaction::hex,
};
use bitcoin::{
    consensus::deserialize,
    hashes::Hash,
    secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey},
    sighash::{Prevouts, SighashCache},
    taproot::{ControlBlock, LeafVersion, TapLeafHash},
    Script, TapSighashType, Transaction,
};
use k256::schnorr::SigningKey;
use serde_json::json;

fn party(index: u8) -> (Participant, SigningKey) {
    let keys = DirectKeys::open(&[index; 64], "REGTEST", crate::DEFAULT_APPLICATION).unwrap();
    let key = keys.escrow_signer(&[index; 32]).unwrap();
    let receive =
        bitcoin_address::receive("REGTEST", &json!(hex(&keys.address_pk(0, 0).unwrap()))).unwrap();
    let participant = read(&json!({
        "chatPK":hex(&[index;32]), "chatSigningPK":hex(&[index + 10;32]),
        "keyId":hex(&[index;16]), "publicKey":hex(&key.verifying_key().to_bytes()),
        "address":receive["address"], "signature": "00".repeat(64),
    }))
    .unwrap();
    (participant, key)
}

fn fixture(arbiter: bool) -> (Policy, [SigningKey; 3]) {
    let (payer, a) = party(1);
    let (payee, b) = party(2);
    let (third, c) = party(3);
    (
        Policy {
            version: 1,
            escrow_id: "33".repeat(16),
            scope: Scope {
                application: crate::DEFAULT_APPLICATION.into(),
                chat_id: "a1".repeat(32),
                network: "REGTEST".into(),
                genesis_hash: "01".repeat(32),
                anchor_hash: "02".repeat(32),
            },
            payer,
            payee,
            arbiter: arbiter.then_some(third),
            amount_sats: 20_000,
            settlement_fee_sats: 250,
            release_height: 201,
            refund_height: 301,
            terms: "deliver the signed receipt".into(),
        },
        [a, b, c],
    )
}

#[test]
fn scoped_wallet_keys_are_distinct_and_recoverable() {
    let keys = |net: &str, id| {
        let wallet = DirectKeys::from_entropy(&[7; 16], net, crate::DEFAULT_APPLICATION).unwrap();
        let public = wallet
            .escrow_signer(&[id; 32])
            .unwrap()
            .verifying_key()
            .to_bytes();
        assert_ne!(&wallet.address_pk(0, 0).unwrap()[1..], public.as_slice());
        assert_ne!(
            &wallet.reveal_pk(&"55".repeat(16)).unwrap()[1..],
            public.as_slice()
        );
        public
    };
    assert_eq!(keys("REGTEST", 1), keys("REGTEST", 1));
    assert_ne!(keys("REGTEST", 1), keys("REGTEST", 2));
    assert_ne!(keys("REGTEST", 1), keys("MAINNET", 1));
}

#[test]
fn policy_changes_rekey_the_deposit_and_invalidate_existing_approvals() {
    let (p, [a, b, _]) = fixture(false);
    let id = "35".repeat(32);
    let deposit = Deposit::new(&p).unwrap();
    let release = Spend::new(&p, &id, Action::Release).unwrap();
    let buyer = release.approve(Role::Payer, &a).unwrap();
    assert!(release.approve(Role::Payer, &b).is_err());
    assert!(Spend::new(&p, &id, Action::Refund)
        .unwrap()
        .verify(&buyer)
        .is_err());
    assert!(Spend::new(&p, &"36".repeat(32), Action::Release)
        .unwrap()
        .verify(&buyer)
        .is_err());
    let mut changed = p.clone();
    changed.terms.push('!');
    assert_ne!(deposit.address, Deposit::new(&changed).unwrap().address);
    assert!(Spend::new(&changed, &id, Action::Release)
        .unwrap()
        .verify(&buyer)
        .is_err());
    changed = p.clone();
    changed.scope.chat_id = "45".repeat(32);
    assert_ne!(deposit.address, Deposit::new(&changed).unwrap().address);
    assert!(release.finalize(&buyer, Some(&buyer)).is_err());
    let mut invalid = p.clone();
    invalid.amount_sats = u64::MAX;
    assert!(Deposit::new(&invalid).is_err());
    invalid = p.clone();
    invalid.payee = p.payer.clone();
    assert!(Deposit::new(&invalid).is_err());
    invalid = p;
    invalid.refund_height = invalid.release_height;
    assert!(Deposit::new(&invalid).is_err());
}

#[test]
fn verified_release_uses_only_the_named_threshold_and_exact_payout() {
    let secp = Secp256k1::verification_only();
    for arbiter in [false, true] {
        let (p, keys) = fixture(arbiter);
        let id = "57".repeat(32);
        let deposit = Deposit::new(&p).unwrap();
        for (first, second) in [(0, 1), (1, 2), (0, 2)] {
            if !arbiter && second == 2 {
                continue;
            }
            let roles = [Role::Payer, Role::Payee, Role::Arbiter];
            let spend = || Spend::new(&p, &id, Action::Release).unwrap();
            let one = spend().approve(roles[first], &keys[first]).unwrap();
            let two = spend().approve(roles[second], &keys[second]).unwrap();
            assert!(spend().finalize(&one, None).is_err());
            let signed = spend().finalize(&one, Some(&two)).unwrap();
            assert_eq!(spend().finalize(&two, Some(&one)).unwrap().hex, signed.hex);
            let mut tx: Transaction =
                deserialize(&decode_hex(signed.hex.as_bytes()).unwrap()).unwrap();
            assert_eq!(tx.compute_txid().to_string(), signed.txid);
            assert_eq!(tx.lock_time.to_consensus_u32(), p.release_height);
            assert_eq!(tx.input[0].previous_output.vout, 0);
            assert_ne!(tx.input[0].sequence, bitcoin::Sequence::MAX);
            assert_eq!(tx.output.len(), 1);
            assert_eq!(tx.output[0].value.to_sat(), p.amount_sats);
            assert_eq!(
                bitcoin_address::encode("REGTEST", &hex(tx.output[0].script_pubkey.as_bytes()))
                    .unwrap(),
                p.payee.address
            );
            assert!(spend().recognizes(&tx).unwrap());
            // Verify the control block with rust-bitcoin and each signature
            // independently with libsecp256k1 against the actual witness.
            let stack: Vec<_> = tx.input[0].witness.iter().collect();
            let n = if arbiter { 3 } else { 2 };
            assert_eq!(stack[n], &[1]);
            let script = Script::from_bytes(stack[n + 1]);
            let control = ControlBlock::decode(stack[n + 2]).unwrap();
            let output_key =
                XOnlyPublicKey::from_slice(&deposit.output.script_pubkey.as_bytes()[2..]).unwrap();
            assert!(control.verify_taproot_commitment(&secp, output_key, script));
            let hash = SighashCache::new(&tx)
                .taproot_script_spend_signature_hash(
                    0,
                    &Prevouts::All(std::slice::from_ref(&deposit.output)),
                    TapLeafHash::from_script(script, LeafVersion::TapScript),
                    TapSighashType::Default,
                )
                .unwrap();
            for (i, (_, participant)) in p.participants().enumerate() {
                let bytes = stack[n - 1 - i];
                if i == first || i == second {
                    let sig = schnorr::Signature::from_slice(bytes).unwrap();
                    let pk = XOnlyPublicKey::from_slice(
                        &decode_hex(participant.public_key.as_bytes()).unwrap(),
                    )
                    .unwrap();
                    secp.verify_schnorr(&sig, &Message::from_digest(hash.to_byte_array()), &pk)
                        .unwrap();
                } else {
                    assert!(bytes.is_empty());
                }
            }
            tx.input[0].witness.clear();
            assert!(!spend().recognizes(&tx).unwrap());
        }
    }
}

#[test]
fn only_payer_can_recover_after_timeout_and_mutual_refund_still_needs_two() {
    let (p, [a, b, _]) = fixture(false);
    let id = "36".repeat(32);
    assert!(Action::Release.admit(&p, Role::Payer, 200).is_err());
    assert!(Action::Release.admit(&p, Role::Payee, 201).is_ok());
    assert!(Action::Timeout.admit(&p, Role::Payer, 300).is_err());
    assert!(Action::Timeout.admit(&p, Role::Payee, 301).is_err());
    assert!(Action::Timeout.admit(&p, Role::Payer, 301).is_ok());
    assert!(Action::Release.admit(&p, Role::Payer, 301).is_err());
    for action in [Action::Refund, Action::Timeout] {
        let spend = || Spend::new(&p, &id, action).unwrap();
        let approval = spend().approve(Role::Payer, &a).unwrap();
        let peer = spend().approve(Role::Payee, &b);
        let signed = if action == Action::Refund {
            assert!(spend().finalize(&approval, None).is_err());
            spend().finalize(&approval, Some(&peer.unwrap())).unwrap()
        } else {
            assert!(peer.is_err());
            spend().finalize(&approval, None).unwrap()
        };
        let tx: Transaction = deserialize(&decode_hex(signed.hex.as_bytes()).unwrap()).unwrap();
        assert_eq!(tx.lock_time.to_consensus_u32(), action.height(&p));
        assert_eq!(
            bitcoin_address::encode("REGTEST", &hex(tx.output[0].script_pubkey.as_bytes()))
                .unwrap(),
            p.payer.address
        );
        assert!(spend().recognizes(&tx).unwrap());
    }
}

#[test]
fn block_delays_are_fixed_at_proposal_and_cannot_mix_with_heights() {
    assert_eq!(
        super::heights(101, None, None, Some(6), Some(144)).unwrap(),
        (107, 245)
    );
    assert_eq!(
        super::heights(106, Some(107), Some(245), None, None).unwrap(),
        (107, 245)
    );
    assert!(super::heights(101, None, None, None, Some(1)).is_err());
    assert!(super::heights(101, None, None, None, Some(u32::MAX)).is_err());
    assert!(super::heights(101, None, Some(245), Some(6), None).is_err());
    assert!(super::heights(101, None, None, Some(6), Some(6)).is_err());
}

#[test]
fn application_and_network_are_signed_and_live_escrow_is_rejected() {
    let (mut policy, keys) = fixture(false);
    let spend = Spend::new(&policy, &"04".repeat(32), Action::Release).unwrap();
    let approval = spend.approve(Role::Payer, &keys[0]).unwrap();
    let original = Deposit::new(&policy).unwrap().address;
    policy.scope.application = "second".into();
    assert_ne!(original, Deposit::new(&policy).unwrap().address);
    assert!(Spend::new(&policy, &"04".repeat(32), Action::Release)
        .unwrap()
        .verify(&approval)
        .is_err());
    policy.scope.network = "MAINNET".into();
    assert!(policy.validate().is_err());
}
