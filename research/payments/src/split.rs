//! A single funded payment becomes two private, individually redeemable claims.
//! The remaining commitments are consumed directly. There is no deposit or note ledger.
use super::*;

#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub enum Split {
    Ready { owner: Hash },
    Claims(Vec<Hash>),
}

#[derive(BorshSerialize, BorshDeserialize)]
pub enum Event {
    Issue([Delivery; 2]),
    Redeem { commitment: Hash, payout: Payout },
}

#[derive(BorshSerialize, BorshDeserialize)]
pub enum Secrets {
    Issue {
        secret: Hash,
        claims: [Note; 2],
    },
    Redeem {
        secret: Hash,
        blind: Hash,
        value: u64,
    },
}

impl Payment for Split {
    type Genesis = Hash;
    type Event = Event;
    type Secrets = Secrets;

    fn open(
        _txid: Hash,
        _vout: u32,
        _available: u64,
        owner: &Hash,
    ) -> Option<(Self, Option<Payout>)> {
        Some((Self::Ready { owner: *owner }, None))
    }

    fn root(&self) -> Hash {
        hash(b"shielded/split/state/v1\0", self)
    }

    fn witness(&self, _: &Event, _: &Secrets) -> Option<Self> {
        Some(self.clone())
    }

    fn advance(
        &self,
        event: &Event,
        credit: Option<u64>,
        _available: u64,
    ) -> Option<(Option<Self>, Option<Payout>)> {
        if credit.is_some() {
            return None;
        }
        match (self, event) {
            (Self::Ready { .. }, Event::Issue(claims)) => {
                if !claims.iter().all(Delivery::valid)
                    || claims[0].commitment == claims[1].commitment
                {
                    return None;
                }
                let remaining = claims.iter().map(|d| d.commitment).collect();
                Some((Some(Self::Claims(remaining)), None))
            }
            (Self::Claims(current), Event::Redeem { commitment, payout }) => {
                let i = current.iter().position(|c| c == commitment)?;
                let mut next = current.clone();
                next.remove(i);
                Some((
                    (!next.is_empty()).then_some(Self::Claims(next)),
                    Some(*payout),
                ))
            }
            _ => None,
        }
    }

    fn authorize(&self, event: &Event, secrets: &Secrets, balance: u64, fee: u64) -> bool {
        match (self, event, secrets) {
            (
                Self::Ready { owner: payer },
                Event::Issue(deliveries),
                Secrets::Issue { secret, claims },
            ) => {
                owner(*secret) == *payer
                    && claims[0].owner != claims[1].owner
                    && note_sum(deliveries, claims).and_then(|sum| sum.checked_add(fee))
                        == Some(balance)
            }
            (
                Self::Claims(_),
                Event::Redeem { commitment, payout },
                Secrets::Redeem {
                    secret,
                    blind,
                    value,
                },
            ) => {
                let note = Note {
                    owner: owner(*secret),
                    value: *value,
                    blind: *blind,
                };
                note.commitment() == *commitment && payout.sats.checked_add(fee) == Some(*value)
            }
            _ => false,
        }
    }
}
