//! Fixed-width, canonical statements. The proof commits to every encrypted delivery byte.
use crate::{
    Hash, hash_bytes,
    memo::Memo,
    profile::{Digest32, Profile},
};
use anyhow::{Context, Result, ensure};

pub const MAX_OUTPUTS: usize = 64;

#[derive(Clone)]
pub struct Sealed {
    pub commitment: Digest32,
    pub memo: Memo,
}

#[derive(Clone)]
pub struct Deposit {
    pub sats: u64,
    pub hidden: Digest32,
    pub memo: Memo,
}

impl Deposit {
    pub(crate) fn note(&self, profile: Profile) -> Result<Sealed> {
        let commitment = profile.commitment_from_hidden(self.sats, &self.hidden)?;
        Ok(Sealed {
            commitment,
            memo: self.memo.clone(),
        })
    }
}

#[derive(Clone, Copy)]
pub struct Payout {
    pub sats: u64,
    /// The exact 32-byte P2MR witness program, with no alternate address encoding.
    pub recipient: Hash,
}

#[derive(Clone)]
pub struct Spend {
    pub anchor: u32,
    pub nullifier: Digest32,
    pub fee: u64,
    pub payout: Option<Payout>,
    pub notes: Vec<Sealed>,
}

#[derive(Clone)]
pub enum Action {
    Deposit(Deposit),
    Spend(Spend),
}

pub(crate) fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
    let (head, tail) = bytes.split_first_chunk::<N>().context("short field")?;
    *bytes = tail;
    Ok(*head)
}

pub(crate) fn digest(profile: Profile, bytes: &mut &[u8]) -> Result<Digest32> {
    profile.validate_digest(&take(bytes)?)
}

fn memo(bytes: &mut &[u8]) -> Result<Memo> {
    Memo::decode(bytes)
}

impl Action {
    pub(crate) fn decode(profile: Profile, mut bytes: &[u8]) -> Result<Self> {
        let [kind] = take(&mut bytes)?;
        let action = match kind {
            0 => {
                let sats = u64::from_le_bytes(take(&mut bytes)?);
                ensure!(sats > 0);
                Self::Deposit(Deposit {
                    sats,
                    hidden: digest(profile, &mut bytes)?,
                    memo: memo(&mut bytes)?,
                })
            }
            1 | 2 => {
                let anchor = u32::from_le_bytes(take(&mut bytes)?);
                let nullifier = digest(profile, &mut bytes)?;
                let fee = u64::from_le_bytes(take(&mut bytes)?);
                let payout = if kind == 2 {
                    let sats = u64::from_le_bytes(take(&mut bytes)?);
                    ensure!(sats > 0);
                    Some(Payout {
                        sats,
                        recipient: take(&mut bytes)?,
                    })
                } else {
                    None
                };
                let [n] = take(&mut bytes)?;
                if payout.is_some() {
                    ensure!(n <= 1, "at most one change note");
                } else {
                    ensure!(
                        (1..=MAX_OUTPUTS).contains(&(n as usize)),
                        "bad payment shape"
                    );
                }
                let notes = (0..n)
                    .map(|_| {
                        Ok(Sealed {
                            commitment: digest(profile, &mut bytes)?,
                            memo: memo(&mut bytes)?,
                        })
                    })
                    .collect::<Result<_>>()?;
                Self::Spend(Spend {
                    anchor,
                    nullifier,
                    fee,
                    payout,
                    notes,
                })
            }
            _ => anyhow::bail!("unknown action"),
        };
        ensure!(bytes.is_empty(), "trailing statement bytes");
        Ok(action)
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut b = Vec::new();
        match self {
            Self::Deposit(d) => {
                b.push(0);
                b.extend(d.sats.to_le_bytes());
                b.extend(d.hidden);
                d.memo.encode(&mut b);
            }
            Self::Spend(s) => {
                b.push(if s.payout.is_some() { 2 } else { 1 });
                b.extend(s.anchor.to_le_bytes());
                b.extend(s.nullifier);
                b.extend(s.fee.to_le_bytes());
                if let Some(p) = &s.payout {
                    b.extend(p.sats.to_le_bytes());
                    b.extend(p.recipient);
                }
                b.push(s.notes.len().try_into()?);
                for n in &s.notes {
                    b.extend(n.commitment);
                    n.memo.encode(&mut b);
                }
            }
        }
        Ok(b)
    }

    pub(crate) fn binding(&self, pool: Hash) -> Result<Hash> {
        Ok(hash_bytes(b"statement", &[&pool, &self.encode()?]))
    }
}
