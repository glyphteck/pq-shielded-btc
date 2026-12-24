//! Private instructions for the six-wallet example. Neither the invoice book nor
//! the individual payment amounts go in the transcript. Each funding wallet
//! samples an amount independently. Its second payment spends its peer's note.
use crate::{
    chain::{Chain, READY},
    clearing::{LAYERS, Transcript, apply_batch, payments},
    joint::{WALLET_PACKET, packet},
    ledger::{Envelope, Ledger, Payout, SpendBody},
    memo::{parse_public_key, public_key},
    pqsb::{Destination, Key, Purpose},
    settlement::{DENOMINATION, EXITS, PARTICIPANTS, PRINCIPAL, Partitions, Row, bind},
    sha256_hash::{ASSET, commitment},
    wallet::{Delivery, Inbox, Wallet},
};
use anyhow::{Context, Result, ensure};
use glyphteck_delivery::{
    local::encode,
    recovery::{Backup, Store},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Invoice {
    pub owner: [u8; 32],
    encryption: Vec<u8>,
}
impl Invoice {
    pub fn from_wallet(wallet: &Wallet) -> Self {
        Self {
            owner: wallet.owner(),
            encryption: public_key(&wallet.cold_encap_key()),
        }
    }
    fn delivery<'a>(&self, attachment: Option<(&'a str, &'a [u8])>) -> Result<Delivery<'a>> {
        Ok(Delivery {
            owner: self.owner,
            ek: parse_public_key(&self.encryption)?,
            attachment,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Directory {
    pub payers: Vec<Invoice>,
    pub receivers: Vec<Invoice>,
}

impl Directory {
    fn slot(&self, wallet: &Wallet, contributor: bool) -> Result<usize> {
        let mut seen = std::collections::HashSet::new();
        ensure!(self.payers.len() == PARTICIPANTS && self.receivers.len() == EXITS - PARTICIPANTS);
        for group in [&self.payers, &self.receivers] {
            ensure!(group.windows(2).all(|w| w[0].owner < w[1].owner));
            for item in group {
                ensure!(seen.insert(item.owner), "repeated invoice");
                parse_public_key(&item.encryption)?;
            }
        }
        let group = if contributor {
            &self.payers
        } else {
            &self.receivers
        };
        let own = Invoice::from_wallet(wallet);
        group
            .iter()
            .position(|i| *i == own)
            .context("wallet's invoice missing")
    }
}

// The two senders to each receiver attach different sized examples. Both
// are padded by the memo codec to the exact same wire size as change.
fn attachment(slot: usize) -> (&'static str, Vec<u8>) {
    if slot.is_multiple_of(2) {
        (
            "text/plain",
            b"payment on regtest "
                .iter()
                .copied()
                .cycle()
                .take(512)
                .collect(),
        )
    } else {
        (
            "application/octet-stream",
            (0u8..=255).cycle().take(4096).collect(),
        )
    }
}

fn check_inbox(inbox: &Inbox) -> Result<()> {
    ensure!(
        inbox.notes.len() == 2
            && inbox
                .notes
                .iter()
                .all(|n| n.value > 0 && n.value < DENOMINATION)
            && inbox.notes.iter().map(|n| n.value).sum::<u64>() == DENOMINATION,
        "expected two notes for one net withdrawal"
    );
    if !inbox.data.is_empty() {
        ensure!(inbox.data.len() == 2);
        for slot in 0..2 {
            let (kind, file) = attachment(slot);
            ensure!(
                inbox
                    .data
                    .iter()
                    .any(|item| item.content_type == kind && item.payload == file),
                "could not recover attachment"
            );
        }
    }
    Ok(())
}

/// Pending instructions have no bitcoin signing authority. Each party checks
/// the confirmed deposits and both batches before preparing its withdrawal.
pub(crate) struct Payments {
    pub rows: Vec<Row>,
    pub contribution: Option<usize>,
    position: usize,
    directory: Directory,
    ledger: Ledger,
    own: Vec<SpendBody>,
    batches: Vec<Envelope>,
    exit: Option<Envelope>,
}

impl Payments {
    pub fn begin(
        chain: &Chain,
        rows: Vec<Row>,
        directory: Directory,
        wallet: &Wallet,
        contribution: Option<usize>,
    ) -> Result<Self> {
        ensure!(chain.blocks.len() == READY as usize);
        let mut opening = chain.deposits()?;
        ensure!(
            rows.iter().all(|r| opening.coins.contains(&r.source)),
            "unconfirmed funding"
        );
        bind(&mut opening.ledger, &rows)?;
        let position = directory.slot(wallet, contribution.is_some())?;
        if let Some(index) = contribution {
            // Rows use outpoint order, whereas the note tree is in block order.
            // Check that the note belongs to this exact funding coin.
            let source = &rows.get(index).context("missing contribution")?.source;
            let pos = opening
                .coins
                .iter()
                .position(|coin| coin == source)
                .context("missing funding coin")?;
            let note = wallet.one(&opening.ledger)?;
            ensure!(
                note.value == PRINCIPAL
                    && opening.ledger.notes()[pos].commitment
                        == commitment(note.value, ASSET, &wallet.owner(), &note.blinding)?,
                "deposit note does not match the funding coin"
            );
        } else {
            ensure!(
                wallet.scan(&opening.ledger)?.notes.is_empty(),
                "unexpected deposit"
            );
        }
        Ok(Self {
            rows,
            contribution,
            position,
            directory,
            ledger: opening.ledger,
            own: Vec::new(),
            batches: Vec::new(),
            exit: None,
        })
    }

    pub fn prove(&mut self, wallet: &Wallet, seed: &Backup) -> Result<Vec<u8>> {
        let layer = self.batches.len();
        ensure!(self.contribution.is_some() && layer == self.own.len() && layer < LAYERS);
        let i = self.position;
        let request = encode(&(
            self.ledger.pool(),
            self.ledger.tree().root(),
            &self.directory,
        ))?;
        let (bytes, proof) =
            seed.reopen()?
                .remember(&format!("payment-{layer}"), &request, || {
                    let (body, proof) = if layer == 0 {
                        // The random amount is above the payer's net outflow and below
                        // the size of a withdrawal. Each member can finish with change.
                        let amount = PRINCIPAL - DENOMINATION
                            + 1
                            + u64::from(rand::random::<u32>() & 0x7ffff);
                        let peer = self.directory.payers[i ^ 1].delivery(None)?;
                        wallet.prove_local_transfer(&self.ledger, &peer, amount, 0)?
                    } else {
                        // Recover both notes privately. Keep the earlier change and
                        // spend the incoming payment to a new wallet, taking change.
                        let mut notes = wallet.scan(&self.ledger)?.notes;
                        ensure!(notes.len() == 2, "expected change and an incoming payment");
                        let cm =
                            commitment(notes[0].value, ASSET, &wallet.owner(), &notes[0].blinding)?;
                        if self.own[0].notes.iter().any(|note| note.commitment == cm) {
                            notes.swap(0, 1);
                        }
                        let keep = DENOMINATION
                            .checked_sub(notes[1].value)
                            .context("change exceeds settlement")?;
                        let value = notes[0]
                            .value
                            .checked_sub(keep)
                            .context("insufficient receipt")?;
                        let (kind, file) = attachment(i);
                        let to = self.directory.receivers[i / 2].delivery(Some((kind, &file)))?;
                        wallet.prove_transfer_from(&self.ledger, &notes[0], &to, value, 0)?
                    };
                    Ok((body.encode()?, proof))
                })?;
        let mut raw = bytes.as_slice();
        let body = SpendBody::decode(&mut raw)?;
        ensure!(raw.is_empty());
        self.own.push(body);
        packet(&(bytes, proof), WALLET_PACKET)
    }

    pub fn apply(&mut self, env: Envelope) -> Result<()> {
        let layer = self.batches.len();
        ensure!(layer < LAYERS);
        if self.contribution.is_some() {
            let expected = self.own.get(layer).context("no payment to confirm")?;
            ensure!(payments(&env)?.contains(expected), "wallet payment missing");
        }
        apply_batch(&mut self.ledger, &env)?;
        self.batches.push(env);
        Ok(())
    }

    pub fn close(&mut self, wallet: &Wallet, seed: &Backup, store: &Store) -> Result<Vec<u8>> {
        ensure!(self.batches.len() == LAYERS && self.exit.is_none());
        let inbox = wallet.scan(&self.ledger)?;
        check_inbox(&inbox)?;
        ensure!(
            inbox.data.is_empty() == self.contribution.is_some(),
            "wrong delivery type"
        );
        let key = Key::issue(store, "withdrawal", Purpose::Individual)?;
        let payout = Payout {
            sats: DENOMINATION,
            recipient: key.address(),
        };
        let request = encode(&(self.ledger.pool(), self.ledger.tree().root(), payout))?;
        let bytes = seed.reopen()?.remember("close", &request, || {
            wallet.close(&self.ledger, payout)?.encode()
        })?;
        self.exit = Some(Envelope::decode(&bytes)?);
        packet(&bytes, WALLET_PACKET)
    }

    pub fn approve(&self, chain: &Chain, parts: &Partitions) -> Result<()> {
        let transcript = Transcript::read(parts)?;
        ensure!(
            self.batches == transcript.batches
                && transcript
                    .claims
                    .contains(self.exit.as_ref().context("wallet has no exit")?),
            "payment or withdrawal changed"
        );
        let mut ledger = chain.deposits()?.ledger;
        transcript.apply(&mut ledger, &self.rows)?;
        Ok(())
    }
}

/// Recover only this wallet's own funds on a new process after the final
/// distribution. The two private receipts are recovered for audit, not reuse.
pub(crate) fn recover(
    chain: &Chain,
    wallet: &Wallet,
    dest: Destination,
) -> Result<glyphteck_regtest::Coin> {
    let paid = chain.settled()?;
    let spend = paid
        .transcript
        .claims
        .iter()
        .find_map(|event| match event {
            Envelope::SingleSpend { spend, .. }
                if spend.payout.is_some_and(|p| p.recipient == dest) =>
            {
                Some(spend)
            }
            _ => None,
        })
        .context("missing confirmed withdrawal")?;
    let redeemed = wallet.redeemed(&paid.ledger, spend)?;
    check_inbox(&redeemed)?;
    ensure!(
        wallet.scan(&paid.ledger)?.notes.is_empty(),
        "unexpected balance after settlement"
    );
    let coin = chain.live.get(&dest).context("withdrawal already spent")?;
    ensure!(paid.settlement.payouts.contains(coin), "wrong payout");
    Ok(coin.clone())
}
