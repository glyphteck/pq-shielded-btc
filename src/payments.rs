//! Wallet-local payment orders. The coordinator schedules proofs and collects
//! public claims. It never needs to read the senders' instruction files.
use crate::{
    Plan,
    chain::{Chain, Opening},
    clearing::{Transcript, apply_batch, payments},
    joint::{WALLET_PACKET, packet},
    ledger::{Envelope, Ledger, Payout, SpendBody},
    memo::{MAX_ATTACHMENT, MAX_CONTENT_TYPE, parse_public_key, public_key},
    plan::Terms,
    pqsb::{Destination, Key, Purpose},
    settlement::{Partitions, Row, bind, check_collection},
    sha256_hash::{ASSET, commitment},
    wallet::{Delivery, Inbox, Wallet},
};
use anyhow::{Context, Result, bail, ensure};
use glyphteck_delivery::{
    local::encode,
    recovery::{Backup, Store},
};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, path::Path};

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Invoice {
    pub owner: [u8; 32],
    pub deposit_sats: u64,
    encryption: Vec<u8>,
}

impl Invoice {
    pub fn from_wallet(wallet: &Wallet, deposit_sats: u64) -> Self {
        Self {
            owner: wallet.owner(),
            deposit_sats,
            encryption: public_key(&wallet.cold_encap_key()),
        }
    }

    fn delivery<'a>(&self, attachment: Option<&'a Attachment>) -> Result<Delivery<'a>> {
        Ok(Delivery {
            owner: self.owner,
            ek: parse_public_key(&self.encryption)?,
            attachment: attachment.map(|a| (a.content_type.as_str(), a.payload.as_slice())),
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Directory {
    pub plan: Plan,
    pub invoices: Vec<Invoice>,
}

/// Names are local aliases for shuffled invoices within each deposit amount.
/// Do not put an order, note opening or attachment in a coordinator request.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Order {
    to: String,
    sats: u64,
    attachment: Option<Attachment>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Attachment {
    content_type: String,
    payload: Vec<u8>,
}

pub(crate) struct Instructions {
    directory: Directory,
    slot: usize,
    orders: Vec<Option<Order>>,
    pub terms: Terms,
}

impl Instructions {
    pub fn load(directory: Directory, path: &Path, wallet: &Wallet, deposit: u64) -> Result<Self> {
        let plan = &directory.plan;
        let terms = plan.terms()?;
        let invoices = &directory.invoices;
        ensure!(invoices.len() == terms.exits, "incomplete invoice list");
        let mut seen = HashSet::new();
        for (i, (item, account)) in invoices.iter().zip(&plan.wallets).enumerate() {
            ensure!(
                item.deposit_sats == account.deposit_sats && seen.insert(item.owner),
                "incorrect invoice"
            );
            if i > 0 && invoices[i - 1].deposit_sats == item.deposit_sats {
                ensure!(
                    invoices[i - 1].owner < item.owner,
                    "unordered invoice group"
                );
            }
            parse_public_key(&item.encryption)?;
        }
        let own = Invoice::from_wallet(wallet, deposit);
        let slot = invoices
            .iter()
            .position(|i| *i == own)
            .context("wallet's invoice missing")?;
        let name = &plan.wallets[slot].name;
        let sends = plan
            .batches
            .iter()
            .map(|senders| senders.contains(name))
            .collect::<Vec<_>>();
        let file = plan.instructions(path, slot);
        let list: Vec<Order> = if sends.contains(&true) || file.try_exists()? {
            glyphteck_regtest::round::read(&file)?
        } else {
            Vec::new()
        };
        let mut list = list.into_iter();
        let mut orders = Vec::with_capacity(sends.len());
        for active in sends {
            if !active {
                orders.push(None);
                continue;
            }
            let order = list.next().context("missing payment order")?;
            ensure!(
                order.sats > 0 && plan.slot(&order.to)? != slot,
                "invalid payment order"
            );
            if let Some(a) = &order.attachment {
                ensure!(
                    (1..=MAX_CONTENT_TYPE).contains(&a.content_type.len())
                        && a.payload.len() <= MAX_ATTACHMENT,
                    "invalid attachment"
                );
            }
            orders.push(Some(order));
        }
        ensure!(list.next().is_none(), "unscheduled payment order");
        Ok(Self {
            directory,
            slot,
            orders,
            terms,
        })
    }

    pub fn deposit(&self) -> u64 {
        self.directory.invoices[self.slot].deposit_sats
    }

    /// Commit to the exact instructions before any deposit is signed. Recovery
    /// rejects changes even if a later payment hasn't been proved yet.
    pub fn remember(&self, seed: &Backup) -> Result<()> {
        seed.reopen()?.remember(
            "instructions",
            &encode(&(&self.directory, self.slot, &self.orders))?,
            || Ok(()),
        )
    }
}

pub(crate) struct Payments {
    pub rows: Vec<Row>,
    pub contribution: Option<usize>,
    instructions: Instructions,
    ledger: Ledger,
    pending: Option<SpendBody>,
    batches: Vec<Envelope>,
    exit: Option<Envelope>,
}

impl Payments {
    pub fn begin(
        mut opening: Opening,
        rows: Vec<Row>,
        instructions: Instructions,
        wallet: &Wallet,
        contribution: Option<usize>,
    ) -> Result<Self> {
        ensure!(
            rows.iter().all(|r| opening.coins.contains(&r.source)),
            "unconfirmed funding"
        );
        bind(instructions.terms, &mut opening.ledger, &rows)?;
        if let Some(index) = contribution {
            let source = &rows.get(index).context("missing contribution")?.source;
            let pos = opening
                .coins
                .iter()
                .position(|coin| coin == source)
                .context("missing funding coin")?;
            let note = wallet.one(&opening.ledger)?;
            ensure!(
                note.value == instructions.deposit()
                    && opening.ledger.notes()[pos].commitment
                        == commitment(note.value, ASSET, &wallet.owner(), &note.blinding)?,
                "deposit note does not match the funding coin"
            );
        } else {
            ensure!(
                instructions.deposit() == 0 && wallet.scan(&opening.ledger)?.notes.is_empty(),
                "unexpected deposit"
            );
        }
        Ok(Self {
            rows,
            contribution,
            instructions,
            ledger: opening.ledger,
            pending: None,
            batches: Vec::new(),
            exit: None,
        })
    }

    pub fn prove(&mut self, wallet: &Wallet, seed: &Backup) -> Result<Option<Vec<u8>>> {
        let step = self.batches.len();
        ensure!(
            self.pending.is_none() && self.exit.is_none(),
            "unfinished payment"
        );
        let Some(order) = self
            .instructions
            .orders
            .get(step)
            .context("no scheduled batch")?
        else {
            return Ok(None);
        };
        let book = &self.instructions.directory;
        let to = book.invoices[book.plan.slot(&order.to)?].delivery(order.attachment.as_ref())?;
        let request = encode(&(self.ledger.pool(), self.ledger.tree().root(), book, order))?;
        let label = format!("payment-{step}");
        let record = seed.reopen()?;
        let (body, frame) = if book.plan.batches[step].len() == 1 {
            let proof = record.remember(&label, &request, || {
                wallet.pay(&self.ledger, &to, order.sats)?.encode()
            })?;
            let Envelope::SingleSpend { spend, .. } = Envelope::decode(&proof)? else {
                bail!("expected a single payment")
            };
            (spend, packet(&proof, WALLET_PACKET)?)
        } else {
            let (bytes, proof) = record.remember(&label, &request, || {
                let (body, proof) =
                    wallet.prove_local_transfer(&self.ledger, &to, order.sats, 0)?;
                Ok((body.encode()?, proof))
            })?;
            let mut raw = bytes.as_slice();
            let body = SpendBody::decode(&mut raw)?;
            ensure!(raw.is_empty());
            (body, packet(&(bytes, proof), WALLET_PACKET)?)
        };
        self.pending = Some(body);
        Ok(Some(frame))
    }

    pub fn apply(&mut self, env: Envelope) -> Result<()> {
        let step = self.batches.len();
        let orders = &self.instructions.orders;
        let scheduled = orders.get(step).context("unexpected payment")?.is_some();
        let spends = payments(&env)?;
        ensure!(
            spends.len() == self.instructions.directory.plan.batches[step].len(),
            "wrong payment count"
        );
        ensure!(
            scheduled == self.pending.is_some(),
            "missing wallet instruction"
        );
        if let Some(body) = &self.pending {
            ensure!(spends.contains(body), "wallet payment missing");
        }
        apply_batch(&mut self.ledger, self.instructions.terms.settled(), &env)?;
        self.pending = None;
        self.batches.push(env);
        Ok(())
    }

    pub fn close(&mut self, wallet: &Wallet, seed: &Backup, store: &Store) -> Result<Vec<u8>> {
        ensure!(self.batches.len() == self.instructions.orders.len() && self.exit.is_none());
        let inbox = wallet.scan(&self.ledger)?;
        ensure!(
            (1..=2).contains(&inbox.notes.len()),
            "each withdrawal needs one or two unspent notes"
        );
        let sats = inbox.balance()?;
        check_collection(sats)?;
        let key = Key::issue(store, "withdrawal", Purpose::Individual)?;
        let payout = Payout {
            sats,
            recipient: key.address(),
        };
        let request = receipt(&self.ledger, &inbox, payout)?;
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
        transcript.apply(chain.terms, &mut ledger, &self.rows)?;
        Ok(())
    }
}

// Reopening the original proof also checks the exact notes and attachments
// recovered by this wallet. None of this request is sent to the driver.
fn receipt(ledger: &Ledger, inbox: &Inbox, payout: Payout) -> Result<Vec<u8>> {
    let notes = inbox
        .notes
        .iter()
        .map(|n| (n.value, n.blinding))
        .collect::<Vec<_>>();
    let files = inbox
        .data
        .iter()
        .map(|d| (d.blinding, &d.content_type, &d.payload))
        .collect::<Vec<_>>();
    encode(&(ledger.pool(), ledger.tree().root(), payout, notes, files))
}

/// Recover this wallet's confirmed output on a new process.
pub(crate) fn recover(
    chain: &Chain,
    wallet: &Wallet,
    seed: &Backup,
    dest: Destination,
) -> Result<glyphteck_regtest::Coin> {
    let paid = chain.settled()?;
    let (event, spend, payout) = paid
        .transcript
        .claims
        .iter()
        .find_map(|event| {
            let Envelope::SingleSpend { spend, .. } = event else {
                return None;
            };
            let payout = spend.payout?;
            (payout.recipient == dest).then_some((event, spend, payout))
        })
        .context("missing confirmed withdrawal")?;
    let redeemed = wallet.redeemed(&paid.ledger, spend)?;
    let request = receipt(&paid.ledger, &redeemed, payout)?;
    let original: Vec<u8> = seed
        .reopen()?
        .remember("close", &request, || bail!("missing original withdrawal"))?;
    ensure!(original == event.encode()?, "withdrawal changed");
    ensure!(
        wallet.scan(&paid.ledger)?.notes.is_empty(),
        "unexpected balance after settlement"
    );
    let coin = chain.live.get(&dest).context("withdrawal already spent")?;
    ensure!(paid.settlement.payouts.contains(coin), "wrong payout");
    Ok(coin.clone())
}
