//! A shared output holds transferable notes. Spends hide the selected note positions.
use super::*;

use super::index::{Entry, Index};

#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct Pool {
    pub id: Hash,
    pub positions: u64,
    index: Index,
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Deposit {
    pub tag: Hash,
    pub value: u64,
    pub change_root: Hash,
    pub memo: Vec<u8>,
}

impl Deposit {
    pub fn delivery(&self) -> Delivery {
        Delivery {
            commitment: commitment(self.tag, self.value),
            memo: self.memo.clone(),
        }
    }
}

#[derive(BorshSerialize, BorshDeserialize)]
pub enum Event {
    Deposit(Deposit),
    Spend {
        nullifiers: [Hash; 2],
        notes: [Delivery; 2],
        payout: Option<Payout>,
    },
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Opening {
    pub position: u64,
    pub value: u64,
    pub blind: Hash,
}

#[derive(BorshSerialize, BorshDeserialize)]
pub enum Secrets {
    Deposit,
    Spend {
        secret: Hash,
        inputs: Vec<Opening>,
        outputs: [Note; 2],
    },
}

impl Pool {
    /// Only the incoming coin can fund the deposit, its fee and its owner's change.
    fn fund(mut self, available: u64, deposit: &Deposit) -> Option<(Self, Option<Payout>)> {
        if deposit.value == 0 {
            return None;
        }
        let sats = available.checked_sub(deposit.value)?;
        self.insert(&deposit.delivery())?;
        let change = (sats > 0).then_some(Payout {
            sats,
            root: deposit.change_root,
        });
        Some((self, change))
    }

    fn insert(&mut self, d: &Delivery) -> Option<()> {
        if !d.valid() {
            return None;
        }
        self.index
            .insert(d.commitment, Entry::Note(self.positions))?;
        self.positions = self.positions.checked_add(1)?;
        Some(())
    }

    pub fn position(&self, key: &Hash) -> Option<u64> {
        let Entry::Note(n) = self.index.get(key)? else {
            return None;
        };
        Some(n)
    }

    pub fn used(&self, n: &Hash) -> bool {
        self.index.get(n) == Some(Entry::Spent)
    }

    pub fn nullifier(&self, secret: Hash, position: u64) -> Hash {
        hash(
            b"shielded/pool/nullifier/v2\0",
            &(secret, self.id, position),
        )
    }

    /// Each spend permanently records two markers. A one-note spend derives
    /// the second in a distinct domain. No public index identifies padding.
    pub fn markers(&self, secret: Hash, inputs: &[Opening]) -> Option<[Hash; 2]> {
        let first = inputs.first()?;
        let second = match inputs {
            [_] => hash(
                b"shielded/pool/padding/v1\0",
                &(secret, self.id, first.position),
            ),
            [a, b] if a.position != b.position => self.nullifier(secret, b.position),
            _ => return None,
        };
        let mut markers = [self.nullifier(secret, first.position), second];
        markers.sort_unstable();
        Some(markers)
    }
}

impl Opening {
    fn commitment(&self, owner: Hash) -> Hash {
        Note {
            owner,
            value: self.value,
            blind: self.blind,
        }
        .commitment()
    }
}

impl Payment for Pool {
    type Genesis = Deposit;
    type Event = Event;
    type Secrets = Secrets;

    fn open(
        txid: Hash,
        vout: u32,
        available: u64,
        deposit: &Deposit,
    ) -> Option<(Self, Option<Payout>)> {
        let id = hash(b"shielded/pool/origin/v1\0", &(txid, vout));
        Self {
            id,
            positions: 0,
            index: Index::default(),
        }
        .fund(available, deposit)
    }

    fn root(&self) -> Hash {
        hash(
            b"shielded/pool/state/v2\0",
            &(self.id, self.positions, self.index.root()),
        )
    }

    fn witness(&self, event: &Event, secrets: &Secrets) -> Option<Self> {
        let mut keys = Vec::new();
        match (event, secrets) {
            (Event::Deposit(d), Secrets::Deposit) => keys.push(d.delivery().commitment),
            (
                Event::Spend {
                    nullifiers, notes, ..
                },
                Secrets::Spend { secret, inputs, .. },
            ) => {
                let owner = owner(*secret);
                keys.extend(inputs.iter().map(|n| n.commitment(owner)));
                keys.extend(nullifiers);
                keys.extend(notes.iter().map(|n| n.commitment));
            }
            _ => return None,
        }
        Some(Self {
            id: self.id,
            positions: self.positions,
            index: self.index.witness(keys),
        })
    }

    fn advance(
        &self,
        event: &Event,
        credit: Option<u64>,
        available: u64,
    ) -> Option<(Option<Self>, Option<Payout>)> {
        let mut next = self.clone();
        let payout = match (event, credit) {
            (Event::Deposit(deposit), Some(amount)) => {
                let (funded, change) = next.fund(amount, deposit)?;
                return Some((Some(funded), change));
            }
            (
                Event::Spend {
                    nullifiers,
                    notes,
                    payout,
                },
                None,
            ) => {
                if nullifiers[0] >= nullifiers[1] || notes[0].commitment >= notes[1].commitment {
                    return None;
                }
                for n in nullifiers {
                    next.index.insert(*n, Entry::Spent)?;
                }
                for d in notes {
                    next.insert(d)?;
                }
                *payout
            }
            _ => return None,
        };
        let remains = available > payout.map_or(0, |p| p.sats);
        Some((remains.then_some(next), payout))
    }

    fn authorize(&self, event: &Event, secrets: &Secrets, _balance: u64, fee: u64) -> bool {
        match (event, secrets) {
            (Event::Deposit(_), Secrets::Deposit) => true,
            (
                Event::Spend {
                    nullifiers,
                    notes,
                    payout,
                },
                Secrets::Spend {
                    secret,
                    inputs,
                    outputs,
                },
            ) => {
                if self.markers(*secret, inputs).as_ref() != Some(nullifiers) {
                    return false;
                }
                let owner = owner(*secret);
                let available = inputs.iter().try_fold(0u64, |total, n| {
                    if n.value == 0 || self.position(&n.commitment(owner))? != n.position {
                        return None;
                    }
                    total.checked_add(n.value)
                });
                let required = notes
                    .iter()
                    .zip(outputs)
                    .try_fold(0u64, |total, (d, n)| {
                        if d.commitment != n.commitment() {
                            return None;
                        }
                        total.checked_add(n.value)
                    })
                    .and_then(|sum| sum.checked_add(payout.map_or(0, |p| p.sats)))
                    .and_then(|sum| sum.checked_add(fee));
                available.is_some() && available == required
            }
            _ => false,
        }
    }
}

// Wallet-side path maintenance. This is outside the pinned guest.
#[cfg(not(target_os = "zkvm"))]
mod paths;
