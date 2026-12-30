//! shielded wallet and local note proofs. bitcoin keys are held separately.
use crate::{
    agg::{LocalSpendProof, prove_local_spend},
    ledger::{
        DepositBody, DepositKind, DepositMemo, Envelope, Ledger, Origin, Payout, RecordedNote,
        SealedNote, SpendBody,
    },
    memo::{
        ColdDecapKey, ColdEncapKey, DecryptedData, NoteSize, ReceivedNote,
        cold_decap_key_from_seed, open_note,
    },
    sha256_hash::{
        ASSET, Digest, InputNote, OutputNote, TREE_DEPTH, commitment, commitment_from_hidden,
        hidden_owner, merkle_step, nullifier, owner,
    },
    single::{PROVER_ENTROPY_BYTES, SingleVerifier, prove_single_multi},
    visibility::Inputs,
};
use anyhow::{Context, Result, ensure};
use glyphteck_delivery::NoteBudget;
use hkdf::Hkdf;
use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;

mod tracking;
mod withdrawals;
pub use tracking::TrackedBalance;
pub use withdrawals::Withdrawals;

fn fill_random(dst: &mut [u8]) {
    SysRng.try_fill_bytes(dst).expect("OS randomness");
}

/// An invoice contains the recipient's public material and the sender's optional attachment.
#[derive(Clone)]
pub struct Delivery<'a> {
    pub(crate) owner: Digest,
    pub(crate) ek: ColdEncapKey,
    pub(crate) size: NoteSize,
    pub(crate) attachment: Option<(&'a str, &'a [u8])>,
}

pub struct Inbox {
    pub notes: Vec<InputNote>,
    pub data: Vec<DecryptedData>,
}

impl Inbox {
    pub fn balance(&self) -> Result<u64> {
        self.notes.iter().try_fold(0u64, |sum, note| {
            sum.checked_add(note.value).context("balance overflow")
        })
    }

    // Follow the agreed payment and withdrawal groups. When both input
    // counts fit, prefer a pair above two live notes and one note otherwise.
    pub(crate) fn select(mut self, budget: NoteBudget, allowed: Inputs) -> Result<Vec<InputNote>> {
        self.notes.sort_by_key(|n| n.value);
        let single = self
            .notes
            .iter()
            .position(|n| allowed != Inputs::Two && budget.change(n.value).is_ok());
        if allowed != Inputs::One && (self.notes.len() > 2 || single.is_none()) {
            let mut left = 0;
            let mut right = self.notes.len().saturating_sub(1);
            while left < right {
                let total = self.notes[left]
                    .value
                    .checked_add(self.notes[right].value)
                    .context("input overflow")?;
                if budget.change(total).is_ok() {
                    let b = self.notes.remove(right);
                    return Ok(vec![self.notes.remove(left), b]);
                }
                match budget {
                    NoteBudget::Exact(target) if total > target => right -= 1,
                    _ => left += 1,
                }
            }
        }
        Ok(vec![
            self.notes
                .remove(single.context("no suitable input notes")?),
        ])
    }
}

/// The note seed recovers memo keys and spend witnesses. Each bitcoin
/// invoice also requires its own separate one-use key backup.
pub struct Wallet {
    seed: Zeroizing<[u8; 32]>,
}

/// Read-only incoming capability. Contains the public owner commitment and
/// the ML-KEM decapsulation key and the local viewing secret for credits and change.
/// Keep private. It can decrypt earlier payments and their attachments.
pub struct IncomingView {
    owner: Digest,
    delivery: ColdDecapKey,
    personal: Zeroizing<Digest>,
}

impl IncomingView {
    /// Export only the viewing capability for protected storage. This is a
    /// secret, never a public invoice or part of an index. Only seeded
    /// ML-KEM keys are used by this wallet.
    pub fn export_secret(&self) -> Result<Zeroizing<Vec<u8>>> {
        let seed = Zeroizing::new(self.delivery.to_seed().context("missing delivery seed")?);
        let mut bytes = Zeroizing::new(Vec::with_capacity(132));
        bytes.extend(b"gsv2");
        bytes.extend(self.owner);
        bytes.extend_from_slice(seed.as_slice());
        bytes.extend_from_slice(self.personal.as_slice());
        Ok(bytes)
    }

    /// A scanner can reopen its own backup without ever seeing the spend
    /// seed. Only pass authenticated material from the encrypted store.
    pub fn from_backup(saved: &crate::memo::recovery::Backup) -> Result<Self> {
        let bytes = saved.reopen()?.recover()?;
        let raw = bytes
            .strip_prefix(b"gsv2")
            .context("expected incoming view")?;
        let (owner, rest) = raw.split_first_chunk::<32>().context("short viewing key")?;
        let (delivery, deposits) = rest
            .split_first_chunk::<64>()
            .context("short delivery key")?;
        Ok(Self {
            owner: *owner,
            delivery: cold_decap_key_from_seed(*delivery),
            personal: Zeroizing::new(deposits.try_into()?),
        })
    }

    /// Scan the complete selected ledger, including change and spent notes.
    /// A returned entry is evidence of receipt, never an unspent balance.
    pub fn history(&self, ledger: &Ledger) -> Result<Vec<ReceivedNote>> {
        let mut received = Vec::new();
        for (i, n) in ledger.notes().iter().enumerate() {
            if let Some(opening) = self.open(n) {
                received.push(ReceivedNote {
                    position: u64::try_from(i)?,
                    commitment: n.commitment,
                    opening,
                });
            }
        }
        Ok(received)
    }

    pub(crate) fn open(&self, note: &RecordedNote) -> Option<DecryptedData> {
        let cm = &note.commitment;
        let opening = match &note.origin {
            Origin::Deposit(body) => self.open_credit(body),
            Origin::Payment(memo) => open_note(&self.delivery, cm, memo),
            Origin::PaymentChange(pair) => pair.decrypt(&self.delivery, &self.personal, cm),
        }?;
        self.verify_opening(cm, opening)
    }

    fn verify_opening(&self, cm: &Digest, opening: DecryptedData) -> Option<DecryptedData> {
        (opening.value > 0
            && commitment(opening.value, ASSET, &self.owner, &opening.blinding).ok() == Some(*cm))
        .then_some(opening)
    }

    fn credit_blind(&self, sats: u64, salt: &Digest) -> Digest {
        let mut bytes = [0; 32];
        let info = [
            b"self-deposit/v1".as_slice(),
            &self.owner,
            &sats.to_le_bytes(),
        ]
        .concat();
        Hkdf::<sha2::Sha512>::new(Some(salt), self.personal.as_slice())
            .expand(&info, &mut bytes)
            .expect("32-byte HKDF output");
        bytes
    }

    pub(crate) fn open_credit(&self, body: &DepositBody) -> Option<DecryptedData> {
        let opening = match &body.memo {
            DepositMemo::Encrypted(memo) => {
                let cm = commitment_from_hidden(body.sats, ASSET, &body.hidden).ok()?;
                self.verify_opening(&cm, open_note(&self.delivery, &cm, memo)?)?
            }
            DepositMemo::Derived(salt) => DecryptedData {
                value: body.sats,
                blinding: self.credit_blind(body.sats, salt),
                content_type: String::new(),
                payload: vec![],
            },
        };
        (body.sats != 0
            && opening.value == body.sats
            && hidden_owner(&self.owner, &opening.blinding) == body.hidden)
            .then_some(opening)
    }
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

    /// Each one-use bitcoin script gets its own receiving identity. Sharing
    /// two invoices must not expose a common note owner or ML-KEM key.
    /// This derives only note and delivery material, never the one-use
    /// bitcoin signer or its live decision.
    pub(crate) fn for_payout(&self, payout: [u8; 32]) -> Self {
        let label = [b"one-use-payout/v1\0".as_slice(), &payout].concat();
        Self::restore(self.derive(&label))
    }

    /// A saved, signed close can be broadcast. Never encrypt it to a
    /// delivery key that a scanner may receive.
    pub(crate) fn close_key(&self, payout: [u8; 32]) -> ColdDecapKey {
        let label = [b"approved-close/v1\0".as_slice(), &payout].concat();
        cold_decap_key_from_seed(*self.derive(&label))
    }

    pub(crate) fn from_backup(saved: &crate::memo::recovery::Backup) -> Result<Self> {
        let raw = saved.reopen()?.recover()?;
        Ok(Self::restore(Zeroizing::new(raw.as_slice().try_into()?)))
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

    fn personal_view(&self) -> Zeroizing<Digest> {
        self.derive(b"self-deposit-view")
    }

    pub fn incoming_view(&self) -> IncomingView {
        IncomingView {
            owner: self.owner(),
            delivery: self.cold_decap_key(),
            personal: self.personal_view(),
        }
    }

    pub fn deposit(&self, sats: u64) -> Result<DepositBody> {
        self.issue(sats, DepositKind::Encrypted)
    }

    /// Only the beneficiary can prepare a derived invoice. Anyone may pay
    /// the exact invoice. A private transfer to someone else still requires
    /// their ordinary delivery address and two fully encrypted outputs.
    pub fn issue(&self, sats: u64, kind: DepositKind) -> Result<DepositBody> {
        ensure!(sats > 0, "zero deposit");
        let mut random = [0; 32];
        fill_random(&mut random);
        match kind {
            DepositKind::Encrypted => self.encrypt_credit(sats, random),
            DepositKind::Derived => {
                let view = self.incoming_view();
                let blinding = view.credit_blind(sats, &random);
                let hidden = hidden_owner(&view.owner, &blinding);
                Ok(DepositBody {
                    sats,
                    hidden,
                    memo: DepositMemo::Derived(random),
                })
            }
        }
    }

    pub(crate) fn encrypt_credit(&self, sats: u64, blinding: Digest) -> Result<DepositBody> {
        let hidden = hidden_owner(&self.owner(), &blinding);
        let cm = commitment_from_hidden(sats, ASSET, &hidden)?;
        let memo = NoteSize::Payment.seal(&self.cold_encap_key(), &cm, sats, &blinding, None)?;
        Ok(DepositBody {
            sats,
            hidden,
            memo: DepositMemo::Encrypted(memo),
        })
    }

    pub fn delivery<'a>(&self, attachment: Option<(&'a str, &'a [u8])>) -> Delivery<'a> {
        Delivery {
            owner: self.owner(),
            ek: self.cold_encap_key(),
            size: if attachment.is_some() {
                NoteSize::Attachment
            } else {
                NoteSize::Payment
            },
            attachment,
        }
    }

    /// For a single payment with positive change. The external recipient
    /// supplies only the ordinary public delivery key and owner commitment.
    pub fn with_change(&self) -> Delivery<'static> {
        Delivery {
            size: NoteSize::PaymentChange,
            ..self.delivery(None)
        }
    }

    /// Read note openings and attachments together. All ciphertexts come from
    /// the verified ledger. There is no separate message or opening service.
    pub fn scan(&self, ledger: &Ledger) -> Result<Inbox> {
        self.read_notes(ledger, |nf| Ok(!ledger.is_spent(nf)))
    }

    fn read_notes(
        &self,
        ledger: &Ledger,
        include: impl Fn(&Digest) -> Result<bool>,
    ) -> Result<Inbox> {
        let sk = self.sk();
        let mut notes = Vec::new();
        let mut data = Vec::new();
        for received in self.incoming_view().history(ledger)? {
            let opening = received.opening;
            let (value, blinding) = (opening.value, opening.blinding);
            if include(&nullifier(&received.commitment, &sk))? {
                if !opening.content_type.is_empty() {
                    data.push(opening);
                }
                notes.push(InputNote {
                    value,
                    sk,
                    blinding,
                    path: ledger.tree().path(usize::try_from(received.position)?)?,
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

    fn output(owner: Digest, value: u64) -> Result<(OutputNote, Digest)> {
        let mut blinding = [0u8; 32];
        fill_random(&mut blinding);
        let cm = commitment(value, ASSET, &owner, &blinding)?;
        Ok((
            OutputNote {
                value,
                owner,
                blinding,
            },
            cm,
        ))
    }

    /// Individual encapsulation for every output, including zero-value padding.
    fn build_output(
        &self,
        to: Option<&Delivery<'_>>,
        size: NoteSize,
        value: u64,
    ) -> Result<(OutputNote, SealedNote)> {
        let own;
        let receiver = match to {
            Some(invoice) => invoice,
            None => {
                own = self.delivery(None);
                &own
            }
        };
        let (note, cm) = Self::output(receiver.owner, value)?;
        let memo = size.seal(
            &receiver.ek,
            &cm,
            value,
            &note.blinding,
            receiver.attachment,
        )?;
        Ok((
            note,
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
        orders: &[(Delivery<'_>, u64)],
        fee: u64,
    ) -> Result<(SpendBody, LocalSpendProof)> {
        let budget = NoteBudget::for_payments(orders, fee)?;
        let selected = self.scan(ledger)?.select(budget, Inputs::Either)?;
        self.prove_transfer_from(ledger, selected, orders, fee)
    }

    fn payment_outputs(
        &self,
        orders: &[(Delivery<'_>, u64)],
        available: u64,
        fee: u64,
    ) -> Result<Vec<(OutputNote, SealedNote)>> {
        let change = NoteBudget::for_payments(orders, fee)?.change(available)?;
        ensure!(
            orders.iter().all(|(to, _)| to.owner != self.owner())
                && orders.windows(2).all(|p| p[0].0.owner != p[1].0.owner),
            "self payment or duplicate recipient"
        );
        let size = orders
            .iter()
            .map(|(d, _)| d.size)
            .max()
            .context("missing recipient")?;
        if size == NoteSize::PaymentChange {
            use crate::memo::change::{Opening, seal};
            let [(to, value)] = orders else {
                anyhow::bail!("payment with change requires one recipient")
            };
            ensure!(to.attachment.is_none(), "no attachment space");
            let (payment, cm) = Self::output(to.owner, *value)?;
            let (own, back) = Self::output(self.owner(), change)?;
            let [incoming, returning] = seal(
                &to.ek,
                &self.personal_view(),
                Opening {
                    commitment: &cm,
                    value: *value,
                    blinding: &payment.blinding,
                },
                Opening {
                    commitment: &back,
                    value: change,
                    blinding: &own.blinding,
                },
            )?;
            return Ok(vec![
                (
                    payment,
                    SealedNote {
                        commitment: cm,
                        memo: incoming,
                    },
                ),
                (
                    own,
                    SealedNote {
                        commitment: back,
                        memo: returning,
                    },
                ),
            ]);
        }
        let mut outputs = orders
            .iter()
            .map(|(to, sats)| self.build_output(Some(to), size, *sats))
            .collect::<Result<Vec<_>>>()?;
        if change > 0 {
            outputs.push(self.build_output(None, size, change)?);
        }
        Ok(outputs)
    }

    /// Spend one or two privately selected notes against one confirmed root.
    pub fn prove_transfer_from(
        &self,
        ledger: &Ledger,
        inputs: Vec<InputNote>,
        orders: &[(Delivery<'_>, u64)],
        fee: u64,
    ) -> Result<(SpendBody, LocalSpendProof)> {
        let outputs = self.outputs_for(&inputs, orders, fee)?;
        self.local_proof(ledger, inputs, outputs, None, fee)
    }

    fn outputs_for(
        &self,
        inputs: &[InputNote],
        orders: &[(Delivery<'_>, u64)],
        fee: u64,
    ) -> Result<Vec<(OutputNote, SealedNote)>> {
        ensure!((1..=2).contains(&inputs.len()), "invalid input count");
        let total = inputs
            .iter()
            .try_fold(0u64, |v, n| v.checked_add(n.value))
            .context("input overflow")?;
        self.payment_outputs(orders, total, fee)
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
            self.build_output(None, NoteSize::Payment, change)?,
            self.build_output(None, NoteSize::Payment, 0)?,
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
            std::slice::from_ref(&input),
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
        let mut outputs = Vec::new();
        if change > 0 {
            outputs.push(self.build_output(None, NoteSize::Payment, change)?);
        }
        self.prove_spend(verifier, ledger, vec![input], outputs, Some(payout), fee)
    }

    /// Send to one recipient with change, or two explicitly priced recipients
    /// when one or two input notes exactly cover both payments.
    pub fn pay(&self, ledger: &Ledger, orders: &[(Delivery<'_>, u64)]) -> Result<Envelope> {
        let budget = NoteBudget::for_payments(orders, 0)?;
        let inputs = self.scan(ledger)?.select(budget, Inputs::Either)?;
        self.pay_from(ledger, inputs, orders)
    }

    pub(crate) fn pay_from(
        &self,
        ledger: &Ledger,
        inputs: Vec<InputNote>,
        orders: &[(Delivery<'_>, u64)],
    ) -> Result<Envelope> {
        let outputs = self.outputs_for(&inputs, orders, 0)?;
        self.prove_spend(SingleVerifier::Sha256V2, ledger, inputs, outputs, None, 0)
    }

    /// Withdraw one or two notes to one payout. For larger inboxes use
    /// `Inbox::withdrawals` to prepare independently spendable outputs.
    pub fn close(&self, ledger: &Ledger, payout: Payout) -> Result<(SpendBody, LocalSpendProof)> {
        self.withdraw_from(ledger, self.scan(ledger)?.notes, payout)
    }

    fn local_proof(
        &self,
        ledger: &Ledger,
        inputs: Vec<InputNote>,
        pairs: Vec<(OutputNote, SealedNote)>,
        payout: Option<Payout>,
        fee: u64,
    ) -> Result<(SpendBody, LocalSpendProof)> {
        let (body, inputs, outputs) = self.spend_parts(ledger, inputs, pairs, payout, fee)?;
        let mut entropy = [0; 32];
        fill_random(&mut entropy);
        let proof = prove_local_spend(
            &ledger.tree().root(),
            &body.to_air_spend(),
            &body.binding(ledger.pool())?,
            &inputs,
            &outputs,
            entropy,
        )?;
        Ok((body, proof))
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
        let inbox = self.scan(ledger)?;
        ensure!(inbox.notes.len() == 2, "expected two unspent notes");
        let change = inbox
            .balance()?
            .checked_sub(pay_sats)
            .and_then(|v| v.checked_sub(payout.map_or(0, |p| p.sats)))
            .and_then(|v| v.checked_sub(fee))
            .context("insufficient consolidated balance")?;
        let mut pairs = vec![self.build_output(Some(to), to.size, pay_sats)?];
        if change > 0 {
            pairs.push(self.build_output(None, to.size, change)?);
        }
        self.prove_spend(verifier, ledger, inbox.notes, pairs, payout, fee)
    }

    fn spend_parts(
        &self,
        ledger: &Ledger,
        mut notes: Vec<InputNote>,
        pairs: Vec<(OutputNote, SealedNote)>,
        payout: Option<Payout>,
        fee: u64,
    ) -> Result<(SpendBody, Vec<InputNote>, Vec<OutputNote>)> {
        let own = self.owner();
        ensure!(
            (1..=2).contains(&notes.len()),
            "a single proof spends one or two notes"
        );
        let root = ledger.tree().root();
        let mut markers = notes
            .iter()
            .map(|n| {
                ensure!(n.sk == self.sk(), "note belongs to another wallet");
                let cm = commitment(n.value, ASSET, &own, &n.blinding)?;
                let marker = nullifier(&cm, &n.sk);
                ensure!(!ledger.is_spent(&marker), "spent note");
                ensure!(
                    n.path.len() == TREE_DEPTH
                        && n.path.iter().fold(cm, |cm, step| merkle_step(&cm, step)) == root,
                    "note does not match the current ledger"
                );
                Ok(marker)
            })
            .collect::<Result<Vec<_>>>()?;
        if let [a, b] = markers.as_slice() {
            ensure!(a != b, "duplicate input note");
            if a > b {
                notes.swap(0, 1);
                markers.swap(0, 1);
            }
        }
        let (outputs, sealed) = Self::outputs(pairs);
        let body = SpendBody {
            anchor: ledger.tree().len(),
            nullifier: markers[0],
            second_nullifier: markers.get(1).copied(),
            fee,
            payout,
            notes: sealed,
        };
        Ok((body, notes, outputs))
    }

    fn prove_spend(
        &self,
        verifier: SingleVerifier,
        ledger: &Ledger,
        notes: Vec<InputNote>,
        pairs: Vec<(OutputNote, SealedNote)>,
        payout: Option<Payout>,
        fee: u64,
    ) -> Result<Envelope> {
        let (body, notes, outputs) = self.spend_parts(ledger, notes, pairs, payout, fee)?;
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

#[cfg(test)]
#[path = "../tests/rounds/outputs.rs"]
mod tests;
