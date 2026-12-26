//! Rebuild the public index from an agreed funding outpoint, then refresh an
//! existing proof against the latest head or replay unmodified-Bitcoin envelopes.
//! Wallet keys never enter the index.
//!
//! State representation (`Profile`) is decoupled from the proof system (`Verifier`):
//! `VerifierSchedule` allows multiple verifiers (e.g., `Sha256V1` -> `Sha256V2`) to
//! spend from the exact same canonical SHA-256 Merkle tree under deterministic
//! block-height activation/sunset rules with zero coin migration.
use super::*;
use bitcoin::{
    TxIn,
    opcodes::all::OP_RETURN,
    script::{Instruction, PushBytesBuf},
};
use profile::{Digest32, InputNote, OutputNote, PathStep, Profile, Verifier, VerifierSchedule};
use sparse_merkle_tree::H256;
use stark::PROVER_ENTROPY_BYTES;

pub struct Proposal {
    pub verifier: Verifier,
    pub action: Action,
    pub proof: Vec<u8>,
}

impl Proposal {
    pub fn deposit(profile: Profile, d: Deposit) -> Self {
        Self {
            verifier: profile.default_verifier(),
            action: Action::Deposit(d),
            proof: Vec::new(),
        }
    }

    pub fn deposit_with(verifier: Verifier, d: Deposit) -> Self {
        Self {
            verifier,
            action: Action::Deposit(d),
            proof: Vec::new(),
        }
    }

    pub fn profile(&self) -> Profile {
        self.verifier.profile()
    }

    pub fn encode_envelope(&self) -> Result<Vec<u8>> {
        let body = self.action.encode()?;
        let mut out = Vec::with_capacity(36 + body.len() + self.proof.len());
        out.extend_from_slice(&self.verifier.id());
        out.extend_from_slice(&u32::try_from(body.len())?.to_le_bytes());
        out.extend_from_slice(&body);
        out.extend_from_slice(&self.proof);
        Ok(out)
    }

    pub fn decode_envelope(mut bytes: &[u8]) -> Result<Self> {
        let verifier_id = take::<32>(&mut bytes)?;
        let verifier = Verifier::from_id(&verifier_id).context("unknown verifier id")?;
        let body_len = u32::from_le_bytes(take(&mut bytes)?) as usize;
        ensure!(body_len <= bytes.len(), "truncated envelope body");
        let (body, proof) = bytes.split_at(body_len);
        let action = Action::decode(verifier.profile(), body)?;
        Ok(Self {
            verifier,
            action,
            proof: proof.to_vec(),
        })
    }

    pub fn read(tx: &Transaction) -> Result<Self> {
        let input = tx.input.first().context("pool input")?;
        let mut w = input.witness.iter();
        let verifier_id: Hash = w
            .next()
            .context("verifier id")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad verifier id"))?;
        let verifier = Verifier::from_id(&verifier_id).context("unknown verifier id")?;
        let _state = w.next().context("state")?;
        let action = Action::decode(verifier.profile(), w.next().context("statement")?)?;
        let proof = w.next().context("proof")?.to_vec();
        ensure!(w.next().is_none());
        Ok(Self {
            verifier,
            action,
            proof,
        })
    }
}

pub struct History {
    profile: Profile,
    schedule: VerifierSchedule,
    head: Head,
    point: OutPoint,
    balance: u64,
    notes: tree::Notes,
    sealed: Vec<Sealed>,
    spent: tree::Spent,
}

impl History {
    fn start(
        schedule: VerifierSchedule,
        opening_verifier: Verifier,
        source: OutPoint,
        deposit: Deposit,
    ) -> Result<(Self, Vec<TxOut>)> {
        let profile = schedule.state();
        ensure!(
            opening_verifier.profile() == profile,
            "opening verifier does not match state profile"
        );
        let first = deposit.note(profile)?;
        let balance = deposit.sats;
        ensure!((1..=Amount::MAX_MONEY.to_sat()).contains(&balance));
        let body = Action::Deposit(deposit).encode()?;
        let mut notes = tree::Notes::new(profile);
        notes.append(first.commitment)?;
        let head = Head {
            verifier: opening_verifier,
            pool: hash_bytes(b"pool", &[&profile.state_id(), &serialize(&source)]),
            count: 1,
            root: notes.root(),
            spent: [0; 32],
            event: hash_bytes(b"publication", &[&body, &[]]),
        };
        let mut op_data = Vec::with_capacity(32 + body.len());
        op_data.extend_from_slice(&opening_verifier.id());
        op_data.extend_from_slice(&body);
        let data = TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(PushBytesBuf::try_from(op_data)?),
        };
        let outputs = vec![head.coin(balance), data];
        Ok((
            Self {
                profile,
                schedule,
                head,
                point: OutPoint::null(),
                balance,
                notes,
                sealed: vec![first],
                spent: tree::Spent::default(),
            },
            outputs,
        ))
    }

    pub fn from_metaprotocol_opening(
        profile: Profile,
        source: OutPoint,
        deposit: Deposit,
    ) -> Result<Self> {
        let v = profile.default_verifier();
        Ok(Self::start(VerifierSchedule::single(v), v, source, deposit)?.0)
    }

    pub fn from_metaprotocol_opening_with_schedule(
        schedule: VerifierSchedule,
        opening_verifier: Verifier,
        source: OutPoint,
        deposit: Deposit,
    ) -> Result<Self> {
        Ok(Self::start(schedule, opening_verifier, source, deposit)?.0)
    }

    pub fn opening(profile: Profile, source: OutPoint, d: Deposit) -> Result<Vec<TxOut>> {
        let v = profile.default_verifier();
        Ok(Self::start(VerifierSchedule::single(v), v, source, d)?.1)
    }

    pub fn from_opening(tx: &Transaction) -> Result<Self> {
        let [input] = tx.input.as_slice() else {
            anyhow::bail!("expected one funding input")
        };
        let data = tx.output.get(1).context("missing genesis note")?;
        let mut script = data.script_pubkey.instructions_minimal();
        ensure!(script.next() == Some(Ok(Instruction::Op(OP_RETURN))));
        let Some(Ok(Instruction::PushBytes(bytes))) = script.next() else {
            anyhow::bail!("missing opening data")
        };
        let mut slice = bytes.as_bytes();
        let verifier_id = take::<32>(&mut slice)?;
        let verifier = Verifier::from_id(&verifier_id).context("unknown verifier id")?;
        let Action::Deposit(d) = Action::decode(verifier.profile(), slice)? else {
            anyhow::bail!("invalid opening")
        };
        let (mut state, expected) = Self::start(
            VerifierSchedule::single(verifier),
            verifier,
            input.previous_output,
            d,
        )?;
        ensure!(tx.output == expected, "unbacked opening");
        state.point = OutPoint::new(tx.compute_txid(), 0);
        Ok(state)
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }
    pub fn schedule(&self) -> &VerifierSchedule {
        &self.schedule
    }
    pub fn balance(&self) -> u64 {
        self.balance
    }
    pub fn tip(&self) -> OutPoint {
        self.point
    }
    pub fn coin(&self) -> TxOut {
        self.head.coin(self.balance)
    }
    pub fn notes(&self) -> &[Sealed] {
        &self.sealed
    }
    pub fn path(&self, index: usize) -> Result<Vec<PathStep>> {
        self.notes.path(index)
    }
    pub fn spent(&self, nf: &Digest32) -> Result<bool> {
        Ok(self.spent.get(&tree::key(nf))? != H256::zero())
    }

    pub fn prove(
        &self,
        input: InputNote,
        deliveries: Vec<(OutputNote, Memo)>,
        payout: Option<Payout>,
        fee: u64,
        entropy: &[u8; PROVER_ENTROPY_BYTES],
    ) -> Result<Proposal> {
        self.prove_with(
            self.profile.default_verifier(),
            input,
            deliveries,
            payout,
            fee,
            entropy,
        )
    }

    pub fn prove_with(
        &self,
        verifier: Verifier,
        input: InputNote,
        deliveries: Vec<(OutputNote, Memo)>,
        payout: Option<Payout>,
        fee: u64,
        entropy: &[u8; PROVER_ENTROPY_BYTES],
    ) -> Result<Proposal> {
        ensure!(
            verifier.profile() == self.profile,
            "verifier {} does not match pool state {}",
            verifier.name(),
            self.profile.name()
        );
        let owner = self.profile.owner(&input.sk)?;
        let cm = self
            .profile
            .commitment(input.value, &owner, &input.blinding)?;
        let nullifier = self.profile.nullifier(&cm, &input.sk)?;
        ensure!(!self.spent(&nullifier)?, "already spent");
        let mut outputs = Vec::new();
        let mut notes = Vec::new();
        for (o, memo) in deliveries {
            let commitment = self.profile.commitment(o.value, &o.owner, &o.blinding)?;
            notes.push(Sealed { commitment, memo });
            outputs.push(o);
        }
        let action = Action::Spend(Spend {
            anchor: self.head.count,
            nullifier,
            fee,
            payout,
            notes,
        });
        let memo_hash = action.binding(self.head.pool)?;
        let Action::Spend(s) = &action else {
            unreachable!()
        };
        let proof = verifier.prove(&self.head.root, s, memo_hash, &input, &outputs, entropy)?;
        Ok(Proposal {
            verifier,
            action,
            proof,
        })
    }

    pub fn apply_proposal(&mut self, proposal: &Proposal) -> Result<()> {
        self.apply_proposal_at(0, proposal)
    }

    /// Deterministically validate and apply a metaprotocol envelope at Bitcoin block `height`.
    /// Enforces `VerifierSchedule` activation/sunset windows on the shared canonical state tree.
    pub fn apply_proposal_at(&mut self, height: u32, proposal: &Proposal) -> Result<()> {
        ensure!(
            proposal.verifier.profile() == self.profile,
            "verifier {} does not match pool state {}",
            proposal.verifier.name(),
            self.profile.name()
        );
        let body = proposal.action.encode()?;
        let (balance, notes, nullifier) = match &proposal.action {
            Action::Deposit(d) => {
                ensure!(proposal.proof.is_empty(), "unexpected deposit proof");
                (
                    self.balance
                        .checked_add(d.sats)
                        .context("deposit overflow")?,
                    vec![d.note(self.profile)?],
                    None,
                )
            }
            Action::Spend(s) => {
                self.schedule.verify_active(proposal.verifier, height)?;
                ensure!(s.anchor > 0 && s.anchor <= self.head.count, "bad anchor");
                ensure!(!self.spent(&s.nullifier)?, "spent note");
                let root = self.notes.root_at(s.anchor)?;
                let memo_hash = proposal.action.binding(self.head.pool)?;
                proposal
                    .verifier
                    .verify(&root, s, memo_hash, &proposal.proof)?;
                let after_fee = self.balance.checked_sub(s.fee).context("unfunded fee")?;
                let balance = if let Some(p) = s.payout {
                    after_fee
                        .checked_sub(p.sats)
                        .context("unfunded withdrawal")?
                } else {
                    after_fee
                };
                (balance, s.notes.clone(), Some(s.nullifier))
            }
        };
        ensure!(balance <= Amount::MAX_MONEY.to_sat(), "money range");
        for note in &notes {
            self.notes.append(note.commitment)?;
        }
        if let Some(nf) = nullifier {
            self.spent.update(tree::key(&nf), tree::marked())?;
        }
        self.sealed.extend(notes);
        self.balance = balance;
        self.head = Head {
            verifier: proposal.verifier,
            pool: self.head.pool,
            count: self.notes.len(),
            root: self.notes.root(),
            spent: (*self.spent.root()).into(),
            event: hash_bytes(b"publication", &[&body, &proposal.proof]),
        };
        Ok(())
    }

    pub fn build(&self, proposal: &Proposal, funding: Option<OutPoint>) -> Result<Transaction> {
        ensure!(self.balance > 0, "closed pool");
        ensure!(proposal.verifier == self.head.verifier, "verifier mismatch");
        let mut state = self.head.pool.to_vec();
        state.extend(self.head.count.to_le_bytes());
        state.extend(self.head.spent);
        state.extend(self.head.event);
        match &proposal.action {
            Action::Deposit(_) => self.notes.checkpoint(self.head.count, &mut state)?,
            Action::Spend(s) => {
                self.notes.checkpoint(s.anchor, &mut state)?;
                let key = tree::key(&s.nullifier);
                let path = self.spent.merkle_proof(vec![key])?.compile(vec![key])?;
                state.extend(path.0);
            }
        }
        let body = proposal.action.encode()?;
        let verifier_id = proposal.verifier.id();
        let witness = Witness::from_slice(&[
            verifier_id.as_slice(),
            state.as_slice(),
            body.as_slice(),
            proposal.proof.as_slice(),
        ]);
        let mut input = vec![TxIn {
            previous_output: self.point,
            witness,
            ..TxIn::default()
        }];
        if let Some(previous_output) = funding {
            input.push(TxIn {
                previous_output,
                ..TxIn::default()
            });
        }
        let output = transition(
            self.head.program(self.balance),
            self.balance,
            &input[0].witness,
            input.len(),
        )?
        .outputs;
        Ok(Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input,
            output,
        })
    }

    pub fn check(&self, tx: &Transaction) -> Result<()> {
        self.checked(tx).map(|_| ())
    }

    fn checked(&self, tx: &Transaction) -> Result<Effect> {
        ensure!(
            self.balance > 0
                && tx
                    .input
                    .first()
                    .is_some_and(|i| i.previous_output == self.point),
            "wrong pool outpoint"
        );
        validate(self.head.program(self.balance), self.balance, tx)
    }

    pub fn apply(&mut self, tx: &Transaction) -> Result<()> {
        let effect = self.checked(tx)?;
        for note in &effect.notes {
            self.notes.append(note.commitment)?;
        }
        if let Some(nf) = effect.nullifier {
            self.spent.update(tree::key(&nf), tree::marked())?;
        }
        ensure!(
            self.notes.root() == effect.next.root
                && *self.spent.root() == H256::from(effect.next.spent),
            "public replay disagrees with compact state"
        );
        self.sealed.extend(effect.notes);
        self.balance = effect.balance;
        self.point = OutPoint::new(tx.compute_txid(), 0);
        self.head = effect.next;
        Ok(())
    }
}
