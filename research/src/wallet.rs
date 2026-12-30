//! A fresh seed is the only private recovery input. The chain carries every opening.
use crate::p2mr::Key;
use anyhow::{Context, Result, ensure};
use glyphteck_binding::Hash;
use glyphteck_delivery::{
    ColdDecapKey, ColdEncapKey, Memo, ReceivedNote, cold_decap_key_from_seed, open_note,
    recovery::Backup, seal_note, tracking,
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

/// Incoming payments and change, including notes already spent. This
/// capability cannot sign or derive spend markers. A separate owner grant
/// is required to track the remaining notes.
pub struct IncomingView {
    owner: Hash,
    delivery: ColdDecapKey,
}

impl IncomingView {
    const VERSION: &[u8; 4] = b"grv1";
    const TRACKING: &[u8; 4] = b"grm1";

    /// Run only on the spending device. Protect this secret in transit and
    /// at rest. It opens old and future deliveries to the same address.
    pub fn export_for_scanner(saved: &Backup) -> Result<Zeroizing<Vec<u8>>> {
        let wallet = Wallet::recover(saved)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(100));
        bytes.extend(Self::VERSION);
        bytes.extend(wallet.owner());
        bytes.extend_from_slice(wallet.delivery_seed().as_slice());
        Ok(bytes)
    }

    /// Restore only a research viewing key from the scanner's encrypted
    /// record. A wallet backup or a stock viewing key is a different type.
    pub fn from_backup(saved: &Backup) -> Result<Self> {
        let bytes = saved.reopen()?.recover()?;
        let raw = bytes
            .strip_prefix(Self::VERSION)
            .context("expected pool incoming view")?;
        let (owner, delivery) = raw
            .split_first_chunk::<32>()
            .context("short pool viewing key")?;
        Ok(Self {
            owner: *owner,
            delivery: cold_decap_key_from_seed(delivery.try_into()?),
        })
    }

    // Each marker depends on a pool and position. Bind those positions
    // to their original encrypted deliveries, even for other wallets.
    fn scope(&self, pool: &Pool, deliveries: &[Delivery], end: u64) -> Result<Hash> {
        let prefix = deliveries
            .get(..usize::try_from(end)?)
            .context("missing pool history")?;
        Ok(glyphteck_binding::hash(
            b"shielded/pool/marker-grant/v1\0",
            &(self.owner, pool.id, prefix),
        ))
    }

    pub(crate) fn tracked_balance(
        &self,
        pool: &Pool,
        deliveries: &[Delivery],
        grant: &Backup,
    ) -> Result<tracking::TrackedBalance> {
        let receipts = self.history(pool, deliveries)?;
        tracking::balance(
            grant,
            Self::TRACKING,
            &receipts,
            |end| {
                let end = u64::from_le_bytes(end);
                ensure!(
                    receipts.iter().all(|r| r.position < end),
                    "new receipt needs a new grant"
                );
                self.scope(pool, deliveries, end)
            },
            |marker| pool.used(marker),
        )
    }

    fn open(&self, d: &Delivery) -> Result<Option<glyphteck_delivery::DecryptedData>> {
        let mut bytes = d.memo.as_slice();
        let memo = Memo::decode(&mut bytes)?;
        ensure!(bytes.is_empty());
        let Some(opening) = open_note(&self.delivery, &d.commitment, &memo) else {
            return Ok(None);
        };
        let note = Note {
            owner: self.owner,
            value: opening.value,
            blind: opening.blinding,
        };
        ensure!(note.commitment() == d.commitment, "incorrect note opening");
        Ok(Some(opening))
    }

    pub fn history(&self, pool: &Pool, deliveries: &[Delivery]) -> Result<Vec<ReceivedNote>> {
        ensure!(pool.positions == u64::try_from(deliveries.len())?);
        let mut notes = Vec::new();
        for (i, d) in deliveries.iter().enumerate() {
            let position = u64::try_from(i)?;
            ensure!(pool.position(&d.commitment) == Some(position));
            if let Some(opening) = self.open(d)?
                && opening.value > 0
            {
                notes.push(ReceivedNote {
                    position,
                    commitment: d.commitment,
                    opening,
                });
            }
        }
        Ok(notes)
    }
}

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
    pub fn create(store: &glyphteck_delivery::recovery::Store) -> Result<Backup> {
        store.record("seed", || {
            let mut seed = Zeroizing::new(vec![0; 32]);
            OsRng.fill_bytes(&mut seed);
            Ok(seed)
        })
    }

    pub fn recover(saved: &Backup) -> Result<Self> {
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

    fn delivery_seed(&self) -> Zeroizing<[u8; 64]> {
        self.derive(b"delivery")
    }

    fn decryption(&self) -> ColdDecapKey {
        cold_decap_key_from_seed(*self.delivery_seed())
    }

    /// A grant for incoming notes must not also give the scanner an
    /// unconfirmed authorization it could submit before the recipient.
    pub(crate) fn authorization_key(&self, pool: Hash) -> ColdDecapKey {
        let label = [b"pending-authorization/v1\0".as_slice(), &pool].concat();
        cold_decap_key_from_seed(*self.derive(&label))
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

    fn incoming_view(&self) -> IncomingView {
        IncomingView {
            owner: self.owner(),
            delivery: self.decryption(),
        }
    }

    pub(crate) fn export_tracking(
        &self,
        pool: &Pool,
        deliveries: &[Delivery],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let view = self.incoming_view();
        let receipts = view.history(pool, deliveries)?;
        let secret = self.secret();
        Ok(tracking::issue(
            IncomingView::TRACKING,
            pool.positions.to_le_bytes(),
            view.scope(pool, deliveries, pool.positions)?,
            receipts.iter().map(|r| pool.nullifier(*secret, r.position)),
        ))
    }

    pub fn scan(&self, pool: &Pool, deliveries: &[Delivery]) -> Result<Vec<Opening>> {
        let secret = self.secret();
        let mut notes = Vec::new();
        for received in self.incoming_view().history(pool, deliveries)? {
            let position = received.position;
            if !pool.used(&pool.nullifier(*secret, position)) {
                notes.push(Opening {
                    position,
                    value: received.opening.value,
                    blind: received.opening.blinding,
                });
            }
        }
        Ok(notes)
    }

    pub fn spend(
        &self,
        pool: &Pool,
        mut inputs: Vec<Opening>,
        recipients: Vec<(Address, u64)>,
        withdrawal: Option<u64>,
        fee: u64,
    ) -> Result<(pool::Event, pool::Secrets)> {
        let consolidating = recipients.is_empty() && withdrawal.is_none();
        if consolidating {
            ensure!(inputs.len() > 2, "no consolidation needed");
            // With n > 2 notes, the quoted balance exceeds (n - 1) fees.
            // The largest two cover at least 2/n of that balance and thus
            // fund this step even if other individual notes are below fee.
            inputs.sort_unstable_by_key(|n| (std::cmp::Reverse(n.value), n.position));
            inputs.truncate(2);
        }
        let secret = self.secret();
        let nullifiers = pool
            .markers(*secret, &inputs)
            .context("expected one or two notes")?;
        let first = nullifiers[0];
        let available = inputs
            .iter()
            .try_fold(0u64, |sum, n| sum.checked_add(n.value))
            .and_then(|total| total.checked_sub(fee))
            .and_then(|total| total.checked_sub(withdrawal.unwrap_or(0)))
            .context("insufficient notes")?;
        let mut sealed = Vec::new();
        let change = if consolidating {
            ensure!(available > 0, "consolidation cannot consume the balance");
            available
        } else if recipients.is_empty() {
            ensure!(withdrawal.is_some_and(|sats| sats > 0), "empty withdrawal");
            // A holder can take a chosen public amount and keep a new
            // private note. A full withdrawal fills both slots with zero.
            available
        } else {
            ensure!(
                recipients.iter().all(|(a, _)| a.owner != self.owner())
                    && recipients.windows(2).all(|r| r[0].0.owner != r[1].0.owner),
                "self payment or duplicate recipient"
            );
            glyphteck_delivery::NoteBudget::for_payments(&recipients, 0)?.change(available)?
        };
        for (address, amount) in recipients {
            sealed.push(address.deliver(amount)?);
        }
        if change > 0 {
            let returned = self.address().deliver(change)?;
            ensure!(
                self.incoming_view()
                    .open(&returned.1)?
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
        let view = self.incoming_view();
        for d in claims {
            if let Some(n) = view.open(d)? {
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
                        blind: n.blinding,
                        value: n.value,
                    },
                ));
            }
        }
        anyhow::bail!("no claim for this backup")
    }
}

#[cfg(test)]
#[path = "../tests/rounds/wallet.rs"]
mod tests;

pub(crate) mod witness;
