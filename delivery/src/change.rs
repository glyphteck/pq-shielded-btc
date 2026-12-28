//! One ML-KEM encapsulation for an ordinary payment with positive change.
//! The two equal-width slots follow commitment order. Together their prefixes
//! carry one ciphertext. Each suffix is an independently authenticated box.
//! The sender uses a private viewing key for its box. No output role is sent.
use super::*;
use std::sync::Arc;

const HALF: usize = MLKEM768_CT_LEN / 2;
const BOX_BYTES: usize = NONCE + OPENING + MAC;
pub(super) const SLOT: usize = HALF + BOX_BYTES;

pub struct Opening<'a> {
    pub commitment: &'a [u8; 32],
    pub value: u64,
    pub blinding: &'a [u8; 32],
}

fn change_key(view: &[u8; 32], capsule: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(capsule), view)
        .expand(b"glyphteck/shielded/payment-change/v1/self", key.as_mut())
        .expect("32-byte HKDF output");
    key
}

impl Opening<'_> {
    fn slot(&self, key: &[u8; 32], prefix: &[u8]) -> Result<Memo> {
        ensure!(self.value > 0 && prefix.len() == HALF);
        let mut plain = Zeroizing::new(Vec::with_capacity(OPENING));
        plain.extend(self.value.to_le_bytes());
        plain.extend(self.blinding);
        let frame = seal_bytes(key, &NoteSize::PaymentChange.aad(self.commitment), plain)?;
        ensure!(frame.len() == BOX_BYTES);
        Ok(Memo([prefix, &frame].concat().into_boxed_slice()))
    }
}

/// Return slots in argument order. Each travels with its own commitment when
/// sorting the two outputs for publication.
pub fn seal(
    recipient: &ColdEncapKey,
    self_view: &[u8; 32],
    payment: Opening<'_>,
    change: Opening<'_>,
) -> Result<[Memo; 2]> {
    ensure!(payment.commitment != change.commitment, "repeated output");
    let (capsule, incoming) = encapsulate(recipient);
    let private = change_key(self_view, &capsule);
    let (first, second) = capsule.split_at(HALF);
    let (pay, own) = if payment.commitment < change.commitment {
        (first, second)
    } else {
        (second, first)
    };
    Ok([payment.slot(&incoming, pay)?, change.slot(&private, own)?])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivery {
    capsule: Arc<[u8; MLKEM768_CT_LEN]>,
    frame: [u8; BOX_BYTES],
}

/// Reassemble exactly one spend in canonical commitment order. Never
/// associate halves from the flattened ledger or from adjacent payments.
pub fn join(left: &Memo, right: &Memo) -> Result<[Delivery; 2]> {
    ensure!(
        left.wire_len() == SLOT && right.wire_len() == SLOT,
        "invalid payment pair"
    );
    let mut capsule = [0; MLKEM768_CT_LEN];
    capsule[..HALF].copy_from_slice(&left.0[..HALF]);
    capsule[HALF..].copy_from_slice(&right.0[..HALF]);
    let capsule = Arc::new(capsule);
    let slot = |memo: &Memo| -> Result<Delivery> {
        Ok(Delivery {
            capsule: capsule.clone(),
            frame: memo.0[HALF..].try_into()?,
        })
    };
    Ok([slot(left)?, slot(right)?])
}

impl Delivery {
    /// Both trials run for both slots. The wallet also checks the decoded
    /// opening against the committed amount, owner and blinding.
    pub fn decrypt(
        &self,
        delivery: &ColdDecapKey,
        self_view: &[u8; 32],
        commitment: &[u8; 32],
    ) -> Option<DecryptedData> {
        let aad = NoteSize::PaymentChange.aad(commitment);
        let incoming = incoming_key(delivery, &self.capsule);
        let private = change_key(self_view, self.capsule.as_slice());
        let plain = match (
            open(&incoming, &aad, &self.frame),
            open(&private, &aad, &self.frame),
        ) {
            (Some(plain), None) | (None, Some(plain)) => plain,
            _ => return None,
        };
        decode_opening(NoteSize::PaymentChange, &plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payment_change_recovers_in_both_orders() -> Result<()> {
        let payee = cold_decap_key_from_seed([1; 64]);
        let payer = cold_decap_key_from_seed([2; 64]);
        for (pay, own) in [([1; 32], [2; 32]), ([2; 32], [1; 32])] {
            let [a, b] = seal(
                payee.encapsulation_key(),
                &[3; 32],
                Opening {
                    commitment: &pay,
                    value: 1500,
                    blinding: &[4; 32],
                },
                Opening {
                    commitment: &own,
                    value: 900,
                    blinding: &[5; 32],
                },
            )?;
            let (left, right) = if pay < own { (&a, &b) } else { (&b, &a) };
            let mut slots = join(left, right)?;
            if pay > own {
                slots.reverse();
            }
            assert_eq!(
                slots[0].decrypt(&payee, &[6; 32], &pay).unwrap().value,
                1500
            );
            assert_eq!(slots[1].decrypt(&payer, &[3; 32], &own).unwrap().value, 900);
            assert!(slots[0].decrypt(&payer, &[3; 32], &pay).is_none());
            assert!(slots[1].decrypt(&payee, &[6; 32], &own).is_none());
            assert!(slots[1].decrypt(&payer, &[3; 32], &pay).is_none());
            assert!(slots[0].decrypt(&payee, &[6; 32], &own).is_none());
            for slot in &mut slots {
                slot.frame[NONCE] ^= 1;
            }
            assert!(slots[0].decrypt(&payee, &[6; 32], &pay).is_none());
            assert!(slots[1].decrypt(&payer, &[3; 32], &own).is_none());
        }
        Ok(())
    }
}
