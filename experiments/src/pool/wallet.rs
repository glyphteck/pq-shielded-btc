//! A fresh 256-bit research backup supporting all three memo tiers (`XWing`, `Compact`,
//! `OffChain`) and interchangeable verifiers on a shared pure-SHA-256 state tree.
use anyhow::{Result, ensure};
use glyphteck_pool::{
    ASSET, Deposit, History, InputNote, Memo, OutputNote, Payout, Profile, Proposal, Sealed,
    Verifier, open_compact, profile::Digest32, seal_compact,
};
use glyphteck_shrincs::Key;
use hkdf::Hkdf;
use orbinum_keys::{derive::WalletRoot, xwing::PublicKey1216};
use orbinum_memo::{NotePlaintext, handshake};
use rand::{RngCore, rngs::OsRng, seq::SliceRandom};
use sha2::Sha512;
use std::collections::HashSet;
use zeroize::Zeroizing;

pub struct Backup {
    profile: Profile,
    seed: Zeroizing<[u8; 32]>,
}

#[derive(Clone)]
pub struct Address {
    pub owner: Digest32,
    pub kem: PublicKey1216,
}

/// Out-of-band note opening delivered over an encrypted channel (0 B memo on L1).
#[derive(Clone, Copy, Debug)]
pub struct OffChainHint {
    pub commitment: Digest32,
    pub value: u64,
    pub blinding: Digest32,
}

/// How an output note's secret `(value, blinding)` is delivered to its recipient.
#[derive(Clone)]
pub enum Delivery {
    /// Cold / unsolicited offline receive: full X-Wing (ML-KEM-768 + X25519) on L1 (~280 vB).
    Cold(Address),
    /// Repeat contact or self-change: 58-byte pure-SHA-256 view-tagged AEAD on L1 (~14.5 vB).
    Compact {
        owner: Digest32,
        shared_key: [u8; 32],
    },
    /// Out-of-band delivery (encrypted chat / relay): 1-byte tag on L1 (~0.25 vB).
    OffChain { owner: Digest32 },
}

fn fresh<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut bytes = Zeroizing::new([0; N]);
    OsRng.fill_bytes(bytes.as_mut());
    bytes
}

/// Losslessly pack any 32-byte digest (Poseidon2 or arbitrary 256-bit SHA-256)
/// into 48 bytes with every 4-byte LE word < 2^24 < KoalaBear::ORDER_U32.
fn pad48(d: &Digest32) -> [u8; 48] {
    let mut out = [0u8; 48];
    for k in 0..10 {
        out[4 * k..4 * k + 3].copy_from_slice(&d[3 * k..3 * k + 3]);
    }
    out[40..42].copy_from_slice(&d[30..32]);
    out
}

fn unpad48(profile: Profile, bytes: &[u8; 48]) -> Option<Digest32> {
    if bytes[42..].iter().any(|&b| b != 0) {
        return None;
    }
    let mut d = [0u8; 32];
    for k in 0..10 {
        if bytes[4 * k + 3] != 0 {
            return None;
        }
        d[3 * k..3 * k + 3].copy_from_slice(&bytes[4 * k..4 * k + 3]);
    }
    d[30..32].copy_from_slice(&bytes[40..42]);
    profile.validate_digest(&d).ok()
}

impl Backup {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            seed: fresh(),
        }
    }

    fn derive<const N: usize>(&self, label: &[u8], context: &[u8]) -> Zeroizing<[u8; N]> {
        let mut key = Zeroizing::new([0; N]);
        Hkdf::<Sha512>::new(
            Some(b"glyphteck/hashcover/shielded/regtest"),
            self.seed.as_slice(),
        )
        .expand_multi_info(&[label, context], key.as_mut())
        .expect("fixed-size HKDF output");
        key
    }

    fn spending_key(&self) -> Digest32 {
        self.profile
            .digest_from_uniform(&self.derive::<64>(b"spending-key", &[]))
    }

    fn self_compact_key(&self) -> [u8; 32] {
        *self.derive::<32>(b"compact-self", &[])
    }

    fn kem_root(&self) -> WalletRoot {
        WalletRoot::from_bytes(*self.derive(b"notes", &[]))
    }

    pub fn address(&self) -> Address {
        Address {
            owner: self
                .profile
                .owner(&self.spending_key())
                .expect("valid derived key"),
            kem: self.kem_root().kem_key(0).public_key(),
        }
    }

    pub fn owner(&self) -> Digest32 {
        self.address().owner
    }

    pub fn payout_key(&self, nf: &Digest32) -> Result<Key> {
        Key::from_seed(&self.derive(b"shrincs/withdrawal", nf))
    }

    fn deliver_mode(
        &self,
        mode: &Delivery,
        sats: u64,
    ) -> Result<(OutputNote, Memo, Option<OffChainHint>)> {
        let blinding = self.profile.digest_from_uniform(&fresh::<64>());
        match mode {
            Delivery::Cold(to) => {
                let cm = self.profile.commitment(sats, &to.owner, &blinding)?;
                let outgoing = self.derive(b"outgoing", &cm);
                let plaintext = NotePlaintext {
                    value: sats.into(),
                    asset: ASSET,
                    blinding: pad48(&blinding),
                };
                let (memo, _) =
                    handshake::seal(&to.kem, &pad48(&to.owner), &fresh(), &outgoing, &plaintext);
                Ok((
                    OutputNote {
                        value: sats,
                        owner: to.owner,
                        blinding,
                    },
                    Memo::XWing(Box::new(memo)),
                    None,
                ))
            }
            Delivery::Compact { owner, shared_key } => {
                let cm = self.profile.commitment(sats, owner, &blinding)?;
                let memo = seal_compact(shared_key, &cm, sats, &blinding);
                Ok((
                    OutputNote {
                        value: sats,
                        owner: *owner,
                        blinding,
                    },
                    memo,
                    None,
                ))
            }
            Delivery::OffChain { owner } => {
                let cm = self.profile.commitment(sats, owner, &blinding)?;
                Ok((
                    OutputNote {
                        value: sats,
                        owner: *owner,
                        blinding,
                    },
                    Memo::OffChain,
                    Some(OffChainHint {
                        commitment: cm,
                        value: sats,
                        blinding,
                    }),
                ))
            }
        }
    }

    fn deliver_self_change(&self, sats: u64) -> Result<(OutputNote, Memo)> {
        let (o, m, _) = self.deliver_mode(
            &Delivery::Compact {
                owner: self.owner(),
                shared_key: self.self_compact_key(),
            },
            sats,
        )?;
        Ok((o, m))
    }

    pub fn deposit(&self, sats: u64) -> Result<Deposit> {
        let (o, memo) = self.deliver_self_change(sats)?;
        let hidden = self.profile.hidden_owner(&o.owner, &o.blinding)?;
        Ok(Deposit { sats, hidden, memo })
    }

    pub fn scan(&self, ledger: &History) -> Result<Vec<InputNote>> {
        self.scan_with(ledger, &[], &[])
    }

    pub fn scan_with(
        &self,
        ledger: &History,
        contact_keys: &[[u8; 32]],
        offchain_hints: &[OffChainHint],
    ) -> Result<Vec<InputNote>> {
        let kem = self.kem_root().kem_key(0);
        let self_key = self.self_compact_key();
        let sk = self.spending_key();
        let owner = self.profile.owner(&sk)?;
        let mut seen = HashSet::new();
        let mut unspent = Vec::new();
        for (i, n) in ledger.notes().iter().enumerate() {
            let opened = match &n.memo {
                Memo::XWing(raw) => handshake::open(&kem, raw.as_slice())
                    .and_then(|o| opening(self.profile, n, &owner, &o.note)),
                Memo::Compact(_) => {
                    let mut found = open_compact(&self_key, &n.commitment, &n.memo)
                        .and_then(|(v, b)| verify_opening(self.profile, n, &owner, v, b));
                    if found.is_none() {
                        for key in contact_keys {
                            if let Some((v, b)) = open_compact(key, &n.commitment, &n.memo)
                                && let Some(ok) = verify_opening(self.profile, n, &owner, v, b)
                            {
                                found = Some(ok);
                                break;
                            }
                        }
                    }
                    found
                }
                Memo::OffChain => offchain_hints.iter().find_map(|h| {
                    (h.commitment == n.commitment)
                        .then(|| verify_opening(self.profile, n, &owner, h.value, h.blinding))
                        .flatten()
                }),
            };
            let Some((value, blinding)) = opened else {
                continue;
            };
            let nf = self.profile.nullifier(&n.commitment, &sk)?;
            if seen.insert(nf) && !ledger.spent(&nf)? {
                unspent.push(InputNote {
                    value,
                    sk,
                    blinding,
                    path: ledger.path(i)?,
                });
            }
        }
        Ok(unspent)
    }

    pub fn sent(&self, ledger: &History) -> Vec<u64> {
        let owner = self.owner();
        ledger
            .notes()
            .iter()
            .filter_map(|n| {
                let Memo::XWing(raw) = &n.memo else {
                    return None;
                };
                let key = self.derive(b"outgoing", &n.commitment);
                let out = handshake::open_outgoing(&key, raw.as_slice())?;
                let recipient = unpad48(self.profile, &out.owner)?;
                if owner == recipient {
                    return None;
                }
                let sent = handshake::open_sent_note(&out, raw.as_slice())?;
                let (value, _) = opening(self.profile, n, &recipient, &sent)?;
                Some(value)
            })
            .collect()
    }

    pub fn one(&self, ledger: &History) -> Result<InputNote> {
        self.one_with(ledger, &[], &[])
    }

    pub fn one_with(
        &self,
        ledger: &History,
        contact_keys: &[[u8; 32]],
        offchain_hints: &[OffChainHint],
    ) -> Result<InputNote> {
        let mut notes = self.scan_with(ledger, contact_keys, offchain_hints)?;
        ensure!(
            notes.len() == 1,
            "expected one recovered note, found {}",
            notes.len()
        );
        Ok(notes.remove(0))
    }

    pub fn pay(
        &self,
        ledger: &History,
        recipients: &[(Address, u64)],
        fee: u64,
    ) -> Result<Proposal> {
        let targets: Vec<_> = recipients
            .iter()
            .map(|(a, v)| (Delivery::Cold(a.clone()), *v))
            .collect();
        Ok(self
            .pay_with(
                self.profile.default_verifier(),
                ledger,
                &targets,
                fee,
                &[],
                &[],
            )?
            .0)
    }

    pub fn pay_with(
        &self,
        verifier: Verifier,
        ledger: &History,
        recipients: &[(Delivery, u64)],
        fee: u64,
        contact_keys: &[[u8; 32]],
        offchain_hints: &[OffChainHint],
    ) -> Result<(Proposal, Vec<OffChainHint>)> {
        let input = self.one_with(ledger, contact_keys, offchain_hints)?;
        let mut rest = input
            .value
            .checked_sub(fee)
            .ok_or_else(|| anyhow::anyhow!("insufficient payment fee"))?;
        let mut outputs = Vec::new();
        let mut hints = Vec::new();
        for (delivery, sats) in recipients {
            rest = rest
                .checked_sub(*sats)
                .ok_or_else(|| anyhow::anyhow!("insufficient balance"))?;
            let (o, m, hint) = self.deliver_mode(delivery, *sats)?;
            if let Some(h) = hint {
                hints.push(h);
            }
            outputs.push((o, m));
        }
        if rest > 0 {
            outputs.push(self.deliver_self_change(rest)?);
        }
        outputs.shuffle(&mut OsRng);
        let proposal = ledger.prove_with(verifier, input, outputs, None, fee, &fresh())?;
        Ok((proposal, hints))
    }

    pub fn withdraw(&self, ledger: &History, sats: u64, fee: u64) -> Result<Proposal> {
        self.withdraw_with(self.profile.default_verifier(), ledger, sats, fee, &[], &[])
    }

    pub fn withdraw_with(
        &self,
        verifier: Verifier,
        ledger: &History,
        sats: u64,
        fee: u64,
        contact_keys: &[[u8; 32]],
        offchain_hints: &[OffChainHint],
    ) -> Result<Proposal> {
        let input = self.one_with(ledger, contact_keys, offchain_hints)?;
        let cm = self
            .profile
            .commitment(input.value, &self.owner(), &input.blinding)?;
        let key = self.payout_key(&self.profile.nullifier(&cm, &input.sk)?)?;
        let payout = Payout {
            sats,
            recipient: key.program(),
        };
        let rest = input
            .value
            .checked_sub(sats)
            .and_then(|s| s.checked_sub(fee))
            .ok_or_else(|| anyhow::anyhow!("insufficient balance for withdrawal and fee"))?;
        let mut change = Vec::new();
        if rest > 0 {
            change.push(self.deliver_self_change(rest)?);
        }
        ledger.prove_with(verifier, input, change, Some(payout), fee, &fresh())
    }
}

fn verify_opening(
    profile: Profile,
    sealed: &Sealed,
    owner: &Digest32,
    value: u64,
    blinding: Digest32,
) -> Option<(u64, Digest32)> {
    if value == 0 {
        return None;
    }
    let expected = profile.commitment(value, owner, &blinding).ok()?;
    (expected == sealed.commitment).then_some((value, blinding))
}

fn opening(
    profile: Profile,
    sealed: &Sealed,
    owner: &Digest32,
    p: &NotePlaintext,
) -> Option<(u64, Digest32)> {
    if p.asset != ASSET || p.value == 0 {
        return None;
    }
    let value = u64::try_from(p.value).ok()?;
    let blind = unpad48(profile, &p.blinding)?;
    verify_opening(profile, sealed, owner, value, blind)
}
