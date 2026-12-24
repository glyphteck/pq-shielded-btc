//! A fresh seed is the only private recovery input. The chain carries every opening.
use crate::p2mr::Key;
use anyhow::{Context, Result, ensure};
use glyphteck_binding::Hash;
use glyphteck_delivery::{
    ColdDecapKey, ColdEncapKey, Memo, cold_decap_key_from_seed, open_note, seal_note,
};
use glyphteck_payments::{
    Delivery, Note, Payout, owner,
    pool::{self, Deposit, Opening, Pool},
    split,
};
use hkdf::Hkdf;
use rand::{RngCore, rngs::OsRng};
use sha2::Sha512;
use zeroize::Zeroizing;

pub struct Wallet(Zeroizing<Hash>);

pub struct Address {
    pub(crate) owner: Hash,
    pub(crate) kem: ColdEncapKey,
}

impl Address {
    fn deliver(&self, value: u64) -> Result<(Note, Delivery)> {
        let mut blind = [0; 32];
        OsRng.fill_bytes(&mut blind);
        let note = Note {
            owner: self.owner,
            value,
            blind,
        };
        let commitment = note.commitment();
        let mut memo = Vec::new();
        seal_note(&self.kem, &commitment, value, &blind, None)?.encode(&mut memo);
        let delivery = Delivery { commitment, memo };
        ensure!(delivery.valid());
        Ok((note, delivery))
    }
}

impl Wallet {
    pub fn create(
        store: &glyphteck_delivery::recovery::Store,
    ) -> Result<glyphteck_delivery::recovery::Backup> {
        store.record("seed", || {
            let mut seed = Zeroizing::new(vec![0; 32]);
            OsRng.fill_bytes(&mut seed);
            Ok(seed)
        })
    }

    pub fn recover(saved: &glyphteck_delivery::recovery::Backup) -> Result<Self> {
        let seed = saved.reopen()?.recover()?;
        Ok(Self(Zeroizing::new(seed.as_slice().try_into()?)))
    }

    fn derive<const N: usize>(&self, purpose: &[u8]) -> Zeroizing<[u8; N]> {
        let hk = Hkdf::<Sha512>::new(Some(b"glyphteck/shielded/research/v1"), self.0.as_slice());
        let mut key = Zeroizing::new([0; N]);
        hk.expand(purpose, key.as_mut()).expect("fixed key length");
        key
    }

    fn secret(&self) -> Zeroizing<Hash> {
        self.derive(b"spend")
    }

    pub fn owner(&self) -> Hash {
        owner(*self.secret())
    }

    fn decryption(&self) -> ColdDecapKey {
        cold_decap_key_from_seed(*self.derive(b"delivery"))
    }

    pub fn address(&self) -> Address {
        Address {
            owner: self.owner(),
            kem: self.decryption().encapsulation_key().clone(),
        }
    }

    pub fn payout(&self, id: Hash) -> Result<Key> {
        let mut purpose = Vec::from(&b"payout/"[..]);
        purpose.extend(id);
        Key::from_seed(&self.derive(&purpose))
    }

    pub fn deposit(&self, value: u64) -> Result<Deposit> {
        let (note, delivery) = self.address().deliver(value)?;
        let tag = note.tag();
        Ok(Deposit {
            tag,
            value,
            change_root: self.payout(tag)?.root(),
            memo: delivery.memo,
        })
    }

    fn open(&self, dk: &ColdDecapKey, d: &Delivery) -> Result<Option<Note>> {
        let mut bytes = d.memo.as_slice();
        let memo = Memo::decode(&mut bytes)?;
        ensure!(bytes.is_empty());
        let Some(opening) = open_note(dk, &d.commitment, &memo) else {
            return Ok(None);
        };
        let note = Note {
            owner: self.owner(),
            value: opening.value,
            blind: opening.blinding,
        };
        ensure!(note.commitment() == d.commitment, "incorrect note opening");
        Ok(Some(note))
    }

    pub fn scan(&self, pool: &Pool, deliveries: &[Delivery]) -> Result<Vec<Opening>> {
        ensure!(pool.positions == u64::try_from(deliveries.len())?);
        let dk = self.decryption();
        let secret = self.secret();
        let mut notes = Vec::new();
        for (i, d) in deliveries.iter().enumerate() {
            let position = u64::try_from(i)?;
            ensure!(pool.position(&d.commitment) == Some(position));
            if let Some(note) = self.open(&dk, d)?
                && note.value > 0
                && !pool.used(&pool.nullifier(*secret, position))
            {
                notes.push(Opening {
                    position,
                    value: note.value,
                    blind: note.blind,
                });
            }
        }
        Ok(notes)
    }

    pub fn spend(
        &self,
        pool: &Pool,
        inputs: Vec<Opening>,
        to: Option<(Address, u64)>,
        withdrawal: Option<u64>,
        fee: u64,
    ) -> Result<(pool::Event, pool::Secrets)> {
        let secret = self.secret();
        let nullifiers = pool
            .markers(*secret, &inputs)
            .context("expected one or two notes")?;
        let first = nullifiers[0];
        let mut change = inputs
            .iter()
            .try_fold(0u64, |sum, n| sum.checked_add(n.value))
            .and_then(|total| total.checked_sub(fee))
            .and_then(|total| total.checked_sub(withdrawal.unwrap_or(0)))
            .context("insufficient notes")?;
        let mut sealed = Vec::new();
        if let Some((address, amount)) = to {
            change = change.checked_sub(amount).context("insufficient payment")?;
            sealed.push(address.deliver(amount)?);
        }
        if change > 0 {
            let returned = self.address().deliver(change)?;
            ensure!(
                self.open(&self.decryption(), &returned.1)?
                    .is_some_and(|n| n.value == change),
                "wallet could not recover its exact change"
            );
            sealed.push(returned);
        }
        while sealed.len() < 2 {
            sealed.push(self.address().deliver(0)?);
        }
        sealed.sort_unstable_by_key(|item| item.1.commitment);
        let [(a, x), (b, y)] = sealed
            .try_into()
            .map_err(|_| anyhow::anyhow!("expected two note slots"))?;
        let outputs = [a, b];
        let notes = [x, y];
        let payout = match withdrawal {
            Some(sats) => Some(Payout {
                sats,
                root: self.payout(first)?.root(),
            }),
            None => None,
        };
        Ok((
            pool::Event::Spend {
                nullifiers,
                notes,
                payout,
            },
            pool::Secrets::Spend {
                secret: *secret,
                inputs,
                outputs,
            },
        ))
    }

    pub fn issue(
        &self,
        a: (Address, u64),
        b: (Address, u64),
    ) -> Result<(split::Event, split::Secrets)> {
        let (n1, d1) = a.0.deliver(a.1)?;
        let (n2, d2) = b.0.deliver(b.1)?;
        Ok((
            split::Event::Issue([d1, d2]),
            split::Secrets::Issue {
                secret: *self.secret(),
                claims: [n1, n2],
            },
        ))
    }

    pub fn claim(
        &self,
        claims: &[Delivery; 2],
        fee: u64,
    ) -> Result<(split::Event, split::Secrets)> {
        let dk = self.decryption();
        for d in claims {
            if let Some(n) = self.open(&dk, d)? {
                let payout = Payout {
                    sats: n.value.checked_sub(fee).context("claim below fee")?,
                    root: self.payout(d.commitment)?.root(),
                };
                return Ok((
                    split::Event::Redeem {
                        commitment: d.commitment,
                        payout,
                    },
                    split::Secrets::Redeem {
                        secret: *self.secret(),
                        blind: n.blind,
                        value: n.value,
                    },
                ));
            }
        }
        anyhow::bail!("no claim for this backup")
    }
}
