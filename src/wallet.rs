//! shielded wallet and local note proofs. bitcoin keys are held separately.
use crate::{
    agg::{LocalSpendProof, prove_local_spend},
    ledger::{DepositBody, Envelope, Ledger, Payout, SealedNote, SpendBody},
    memo::{
        ColdDecapKey, ColdEncapKey, DecryptedData, cold_decap_key_from_seed, open_note, seal_note,
    },
    sha256_hash::{
        ASSET, Digest, InputNote, OutputNote, TREE_DEPTH, commitment, commitment_from_hidden,
        hidden_owner, merkle_step, nullifier, owner,
    },
    single::{PROVER_ENTROPY_BYTES, SingleVerifier, prove_single, prove_single_multi},
};
use anyhow::{Context, Result, ensure};
use hkdf::Hkdf;
use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;

fn fill_random(dst: &mut [u8]) {
    SysRng.try_fill_bytes(dst).expect("OS randomness");
}

/// An invoice contains the recipient's public material and the sender's optional attachment.
pub struct Delivery<'a> {
    pub(crate) owner: Digest,
    pub(crate) ek: ColdEncapKey,
    pub(crate) attachment: Option<(&'a str, &'a [u8])>,
}

pub struct Inbox {
    pub notes: Vec<InputNote>,
    pub data: Vec<DecryptedData>,
}

/// The note seed recovers memo keys and spend witnesses. Each bitcoin
/// invoice also requires its own separate one-use key backup.
pub struct Wallet {
    seed: Zeroizing<[u8; 32]>,
}

impl Wallet {
    pub fn new() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        fill_random(seed.as_mut());
        Self { seed }
    }

    fn derive<const N: usize>(&self, label: &[u8]) -> Zeroizing<[u8; N]> {
        let mut out = Zeroizing::new([0u8; N]);
        Hkdf::<sha2::Sha512>::new(Some(crate::STOCK_DOMAIN), self.seed.as_slice())
            .expand(label, out.as_mut())
            .expect("hkdf");
        out
    }

    pub(crate) fn backup(self) -> Zeroizing<[u8; 32]> {
        self.seed
    }

    pub(crate) fn restore(seed: Zeroizing<[u8; 32]>) -> Self {
        Self { seed }
    }

    pub fn sk(&self) -> Digest {
        *self.derive::<32>(b"spending-key")
    }

    pub fn owner(&self) -> Digest {
        owner(&self.sk())
    }

    pub fn cold_decap_key(&self) -> ColdDecapKey {
        cold_decap_key_from_seed(*self.derive::<64>(b"mlkem768-seed"))
    }

    pub fn cold_encap_key(&self) -> ColdEncapKey {
        self.cold_decap_key().encapsulation_key().clone()
    }

    pub fn deposit(&self, sats: u64) -> Result<DepositBody> {
        let mut blinding = [0u8; 32];
        fill_random(&mut blinding);
        let own = self.owner();
        let hidden = hidden_owner(&own, &blinding);
        let cm = commitment_from_hidden(sats, ASSET, &hidden)?;
        let memo = seal_note(&self.cold_encap_key(), &cm, sats, &blinding, None)?;
        Ok(DepositBody { sats, hidden, memo })
    }

    pub fn delivery<'a>(&self, attachment: Option<(&'a str, &'a [u8])>) -> Delivery<'a> {
        Delivery {
            owner: self.owner(),
            ek: self.cold_encap_key(),
            attachment,
        }
    }

    /// Read note openings and attachments together. All ciphertexts come from
    /// the verified ledger. There is no separate message or opening service.
    pub fn scan(&self, ledger: &Ledger) -> Result<Inbox> {
        self.read_notes(ledger, |nf| !ledger.is_spent(nf))
    }

    /// Recover exactly the two notes behind this wallet's confirmed withdrawal,
    /// without counting either one as a current balance.
    pub(crate) fn redeemed(&self, ledger: &Ledger, spend: &SpendBody) -> Result<Inbox> {
        let second = spend.second_nullifier.context("missing second marker")?;
        let notes = self.read_notes(ledger, |nf| *nf == spend.nullifier || *nf == second)?;
        ensure!(
            notes.notes.len() == 2
                && notes.notes.iter().map(|n| n.value).sum::<u64>()
                    == spend.payout.context("missing withdrawal")?.sats
                && ledger.is_spent(&spend.nullifier)
                && ledger.is_spent(&second),
            "withdrawal does not match recovered notes"
        );
        Ok(notes)
    }

    fn read_notes(&self, ledger: &Ledger, include: impl Fn(&Digest) -> bool) -> Result<Inbox> {
        let sk = self.sk();
        let own = owner(&sk);
        let dk = self.cold_decap_key();
        let mut notes = Vec::new();
        let mut data = Vec::new();
        for (i, n) in ledger.notes().iter().enumerate() {
            let cm = &n.commitment;
            let Some(opening) = open_note(&dk, cm, &n.memo) else {
                continue;
            };
            let (value, blinding) = (opening.value, opening.blinding);
            if value == 0 || commitment(value, ASSET, &own, &blinding).ok() != Some(*cm) {
                continue;
            }
            if include(&nullifier(cm, &sk)) {
                if !opening.content_type.is_empty() {
                    data.push(opening);
                }
                notes.push(InputNote {
                    value,
                    sk,
                    blinding,
                    path: ledger.tree().path(i)?,
                });
            }
        }
        Ok(Inbox { notes, data })
    }

    pub fn one(&self, ledger: &Ledger) -> Result<InputNote> {
        let mut notes = self.scan(ledger)?.notes;
        ensure!(notes.len() == 1, "expected 1 note, found {}", notes.len());
        Ok(notes.remove(0))
    }

    /// One delivery format for every output, including zero-value padding.
    fn build_output(
        &self,
        to: Option<&Delivery<'_>>,
        value: u64,
    ) -> Result<(OutputNote, SealedNote)> {
        let mut blinding = [0u8; 32];
        fill_random(&mut blinding);
        let owner = to.map_or_else(|| self.owner(), |invoice| invoice.owner);
        let cm = commitment(value, ASSET, &owner, &blinding)?;
        let own;
        let receiver = match to {
            Some(invoice) => invoice,
            None => {
                own = self.delivery(None);
                &own
            }
        };
        let memo = seal_note(&receiver.ek, &cm, value, &blinding, receiver.attachment)?;
        Ok((
            OutputNote {
                value,
                owner,
                blinding,
            },
            SealedNote {
                commitment: cm,
                memo,
            },
        ))
    }

    // A commitment contains fresh blinding. Its order never encodes a payee role.
    fn outputs(mut pairs: Vec<(OutputNote, SealedNote)>) -> (Vec<OutputNote>, Vec<SealedNote>) {
        pairs.sort_unstable_by_key(|p| p.1.commitment);
        pairs.into_iter().unzip()
    }

    pub fn prove_local_transfer(
        &self,
        ledger: &Ledger,
        to: &Delivery<'_>,
        pay_sats: u64,
        fee: u64,
    ) -> Result<(SpendBody, LocalSpendProof)> {
        self.prove_transfer_from(ledger, &self.one(ledger)?, to, pay_sats, fee)
    }

    /// Spend one selected, unspent note from a scan of the current ledger.
    pub fn prove_transfer_from(
        &self,
        ledger: &Ledger,
        input: &InputNote,
        to: &Delivery<'_>,
        pay_sats: u64,
        fee: u64,
    ) -> Result<(SpendBody, LocalSpendProof)> {
        ensure!(pay_sats > 0, "expected positive payment");
        ensure!(input.sk == self.sk(), "note belongs to another wallet");
        let change = input
            .value
            .checked_sub(pay_sats)
            .and_then(|v| v.checked_sub(fee))
            .context("insufficient balance")?;
        ensure!(change > 0, "expected positive change");
        let cm_in = commitment(input.value, ASSET, &owner(&input.sk), &input.blinding)?;
        let nf = nullifier(&cm_in, &input.sk);
        ensure!(!ledger.is_spent(&nf), "spent note");
        let root = ledger.tree().root();
        ensure!(
            input.path.len() == TREE_DEPTH
                && input
                    .path
                    .iter()
                    .fold(cm_in, |cm, step| merkle_step(&cm, step))
                    == root,
            "note does not match the current ledger"
        );

        let (outputs, notes) = Self::outputs(vec![
            self.build_output(Some(to), pay_sats)?,
            self.build_output(None, change)?,
        ]);

        let body = SpendBody {
            anchor: ledger.tree().len(),
            nullifier: nf,
            second_nullifier: None,
            fee,
            payout: None,
            notes,
        };
        let memo_hash = body.binding(ledger.pool())?;
        let mut entropy = [0u8; 32];
        fill_random(&mut entropy);
        let local = prove_local_spend(
            &root,
            &body.to_air_spend(),
            &memo_hash,
            input,
            &outputs,
            entropy,
        )?;
        Ok((body, local))
    }

    /// Build a 2-slot withdrawal leaf for recursive aggregation.
    pub fn prove_local_withdrawal(
        &self,
        ledger: &Ledger,
        payout: Payout,
        fee: u64,
    ) -> Result<(SpendBody, LocalSpendProof)> {
        let input = self.one(ledger)?;
        let change = input
            .value
            .checked_sub(payout.sats)
            .and_then(|v| v.checked_sub(fee))
            .context("insufficient balance for withdrawal")?;
        let own = self.owner();
        let cm_in = commitment(input.value, ASSET, &own, &input.blinding)?;
        let nf = nullifier(&cm_in, &input.sk);

        let (outputs, notes) = Self::outputs(vec![
            self.build_output(None, change)?,
            self.build_output(None, 0)?,
        ]);

        let body = SpendBody {
            anchor: ledger.tree().len(),
            nullifier: nf,
            second_nullifier: None,
            fee,
            payout: Some(payout),
            notes,
        };
        let root = ledger.tree().root();
        let memo_hash = body.binding(ledger.pool())?;
        let mut entropy = [0u8; 32];
        fill_random(&mut entropy);
        let local = prove_local_spend(
            &root,
            &body.to_air_spend(),
            &memo_hash,
            &input,
            &outputs,
            entropy,
        )?;
        Ok((body, local))
    }

    /// Prove a sha-256 1-in withdrawal (`Sha256V1` or `Sha256V2`, zero Poseidon).
    pub fn prove_single_withdrawal(
        &self,
        verifier: SingleVerifier,
        ledger: &Ledger,
        payout: Payout,
        fee: u64,
    ) -> Result<Envelope> {
        let input = self.one(ledger)?;
        let change = input
            .value
            .checked_sub(payout.sats)
            .and_then(|v| v.checked_sub(fee))
            .context("insufficient balance for single withdrawal")?;
        let own = self.owner();
        let cm_in = commitment(input.value, ASSET, &own, &input.blinding)?;
        let nf = nullifier(&cm_in, &input.sk);

        let mut outputs = Vec::new();
        let mut sealed = Vec::new();
        if change > 0 {
            let (o, s) = self.build_output(None, change)?;
            outputs.push(o);
            sealed.push(s);
        }
        let body = SpendBody {
            anchor: ledger.tree().len(),
            nullifier: nf,
            second_nullifier: None,
            fee,
            payout: Some(payout),
            notes: sealed,
        };
        let root = ledger.tree().root();
        let memo_hash = body.binding(ledger.pool())?;
        let mut entropy = [0u8; PROVER_ENTROPY_BYTES];
        fill_random(&mut entropy);
        let proof = prove_single(
            verifier,
            &root,
            &body.to_air_spend(),
            &memo_hash,
            &input,
            &outputs,
            &entropy,
        )?;
        Ok(Envelope::SingleSpend {
            verifier_id: verifier.id(),
            spend: body,
            proof,
        })
    }

    fn two_notes(&self, ledger: &Ledger) -> Result<([InputNote; 2], u64)> {
        let notes: [InputNote; 2] =
            self.scan(ledger)?
                .notes
                .try_into()
                .map_err(|notes: Vec<InputNote>| {
                    anyhow::anyhow!("expected 2 unspent notes, found {}", notes.len())
                })?;
        let total = notes[0]
            .value
            .checked_add(notes[1].value)
            .context("input sum overflow")?;
        Ok((notes, total))
    }

    /// Withdraw both unspent notes in full. Bitcoin fees are paid separately.
    pub fn close(&self, ledger: &Ledger, payout: Payout) -> Result<Envelope> {
        let (notes, total) = self.two_notes(ledger)?;
        ensure!(payout.sats == total, "payout must equal the full balance");
        self.prove_pair(
            SingleVerifier::Sha256V2,
            ledger,
            notes,
            Vec::new(),
            Some(payout),
            0,
        )
    }

    /// Merge two unspent notes with an optional withdrawal and encrypted attachment.
    pub fn prove_single_consolidate(
        &self,
        verifier: SingleVerifier,
        ledger: &Ledger,
        to: &Delivery<'_>,
        pay_sats: u64,
        payout: Option<Payout>,
        fee: u64,
    ) -> Result<Envelope> {
        let (notes, total_in) = self.two_notes(ledger)?;
        let payout_sats = payout.map_or(0, |p| p.sats);
        let change = total_in
            .checked_sub(pay_sats)
            .and_then(|v| v.checked_sub(payout_sats))
            .and_then(|v| v.checked_sub(fee))
            .context("insufficient consolidated balance")?;
        let mut pairs = vec![self.build_output(Some(to), pay_sats)?];
        if change > 0 {
            pairs.push(self.build_output(None, change)?);
        }
        self.prove_pair(verifier, ledger, notes, pairs, payout, fee)
    }

    fn prove_pair(
        &self,
        verifier: SingleVerifier,
        ledger: &Ledger,
        mut notes: [InputNote; 2],
        pairs: Vec<(OutputNote, SealedNote)>,
        payout: Option<Payout>,
        fee: u64,
    ) -> Result<Envelope> {
        let own = self.owner();
        let cm0 = commitment(notes[0].value, ASSET, &own, &notes[0].blinding)?;
        let cm1 = commitment(notes[1].value, ASSET, &own, &notes[1].blinding)?;
        let mut nf0 = nullifier(&cm0, &notes[0].sk);
        let mut nf1 = nullifier(&cm1, &notes[1].sk);
        ensure!(nf0 != nf1, "duplicate input note");
        // Keep each witness paired with its public nullifier without revealing scan order.
        if nf0 > nf1 {
            notes.swap(0, 1);
            std::mem::swap(&mut nf0, &mut nf1);
        }
        let (outputs, sealed) = Self::outputs(pairs);
        let body = SpendBody {
            anchor: ledger.tree().len(),
            nullifier: nf0,
            second_nullifier: Some(nf1),
            fee,
            payout,
            notes: sealed,
        };
        let root = ledger.tree().root();
        let memo_hash = body.binding(ledger.pool())?;
        let mut entropy = [0u8; PROVER_ENTROPY_BYTES];
        fill_random(&mut entropy);
        let proof = prove_single_multi(
            verifier,
            &root,
            &body.to_air_spend(),
            &memo_hash,
            &notes,
            &outputs,
            &entropy,
        )?;
        Ok(Envelope::SingleSpend {
            verifier_id: verifier.id(),
            spend: body,
            proof,
        })
    }
}

impl Default for Wallet {
    fn default() -> Self {
        Self::new()
    }
}
