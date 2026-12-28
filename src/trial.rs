//! Public experiments on stock bitcoin. Synthetic-credit measurements
//! exclude funding and settlement. The collection and fee examples reuse
//! full rounds. Use StockRound::replay for complete settlement accounting.

use crate::{
    PaymentWindow,
    agg::Root,
    availability::Availability,
    chain::{Chain, schedule},
    index::{Checkpoint, Index},
    ledger::{DepositBody, DepositKind, Envelope, Ledger, MAX_BATCH_SPENDS},
    memo::NoteSize,
    ordering::{PaymentBook, Position},
    plan::Terms,
    pqsb::{RATE, destination, pay, verify_payment},
    settlement::{SERVICE, data},
    witness::{Carrier, Layout, Padding, Publisher, WitnessPlan},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Network, OutPoint, Transaction, TxOut,
    blockdata::constants::{COINBASE_MATURITY, genesis_block},
};
use glyphteck_regtest::{Coin, Engine, RegtestNode, read_data, round};
use serde::{Deserialize, Serialize};
use std::path::Path;

mod collections;
mod fees;
mod package;
mod sponsor;
pub use collections::{CollectionTiming, collections};
pub use fees::{FeeStatus, FeeTicket};
pub use package::{PublicationPackage, accelerate};
pub use sponsor::{FeeBudget, FeeIncrease, FeeReserve, Sponsor, Sponsored};

pub(crate) const OPENING: u64 = 150_000;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Measurement {
    pub(crate) synthetic_deposits: Vec<String>,
    pub(crate) blocks: Vec<String>,
}

/// Select the number of markers per payment and whether all credit
/// records must also be inside the signed publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Workload {
    Payments(usize),
    Combine(usize),
    IssueAndPay(usize, DepositKind, NoteSize),
}

impl Workload {
    pub fn count(self) -> usize {
        match self {
            Self::Payments(n) | Self::Combine(n) | Self::IssueAndPay(n, ..) => n,
        }
    }

    pub(crate) fn delivery(self) -> NoteSize {
        match self {
            Self::IssueAndPay(_, _, size) => size,
            Self::Payments(_) | Self::Combine(_) => NoteSize::Payment,
        }
    }

    pub(crate) fn inputs(self) -> usize {
        if matches!(self, Self::Payments(_)) {
            1
        } else {
            2
        }
    }

    pub(crate) fn includes_credits(self) -> bool {
        matches!(self, Self::IssueAndPay(..))
    }
}

pub(crate) fn credits(deposits: &[String]) -> Result<Vec<DepositBody>> {
    deposits
        .iter()
        .map(|raw| {
            let Envelope::Deposit(d) = Envelope::decode(&hex::decode(raw)?)? else {
                anyhow::bail!("expected a synthetic deposit");
            };
            ensure!(d.sats == OPENING);
            Ok(d)
        })
        .collect()
}

pub(crate) fn open(deposits: &[DepositBody]) -> Result<Ledger> {
    let mut entries = deposits.iter().cloned();
    let first = entries.next().context("no credits")?;
    let mut ledger = Ledger::open(OutPoint::null(), first, schedule()?)?;
    for entry in entries {
        ledger.apply_at(1, &Envelope::Deposit(entry))?;
    }
    Ok(ledger)
}

/// A fee and data-availability report for a single signed publication.
#[derive(Serialize)]
pub struct Report {
    pub scope: &'static str,
    pub profile: Root,
    pub publisher: Publisher,
    pub availability: Availability,
    pub carrier: Option<Carrier>,
    pub padding: Option<Padding>,
    pub transfers: usize,
    pub inputs: usize,
    pub published_credits: usize,
    pub credit_recovery: DepositKind,
    pub credit_bytes: usize,
    pub native_proof_bytes: usize,
    pub proof_bytes: usize,
    pub delivery: NoteSize,
    pub delivery_bytes: usize,
    pub window_bytes: usize,
    pub on_chain_bytes: usize,
    pub archive_bytes: usize,
    pub padded_bytes: usize,
    pub parent_vbytes: usize,
    pub reveals: usize,
    pub reveal_vbytes: usize,
    pub vbytes: usize,
    pub miner_sats: u64,
    pub service_sats: u64,
    pub note_root: String,
    pub tip: bitcoin::BlockHash,
}

pub struct Verified {
    pub ledger: Ledger,
    pub window: PaymentWindow,
    pub report: Report,
    // Only the synthetic publication trial can reuse these data outputs.
    // The signer never sees any reserve, private note or withdrawal key.
    deposits: Vec<DepositBody>,
    data_outputs: Vec<TxOut>,
}

impl Verified {
    /// Re-encode the same native proof for a separate publication experiment.
    /// Every spend, owner commitment and encrypted delivery remains identical.
    /// The new wire commitment starts a different history after this payment.
    pub fn dense_window(&self) -> Result<PaymentWindow> {
        ensure!(
            self.report.profile == Root::Compact,
            "expected a compact source"
        );
        let mut window = PaymentWindow::decode(&self.window.encode()?)?;
        for group in &mut window.groups {
            let Envelope::AggBatch {
                verifier_id,
                spends,
                proof,
            } = group
            else {
                anyhow::bail!("expected an aggregate")
            };
            let shape = spends.first().context("empty payment group")?.shape()?;
            let width = crate::statement::width(spends.len())?;
            let pin = crate::chain::verifier(Root::Compact, shape, width)?;
            ensure!(pin == crate::chain::verifier(Root::Dense, shape, width)?);
            let identity = |root| crate::ledger::agg_verifier_id(root, shape, width, pin);
            ensure!(*verifier_id == identity(Root::Compact));
            *verifier_id = identity(Root::Dense);
            *proof = Root::Dense.encode(Root::Compact.decode(proof)?.into_owned())?;
        }
        Ok(window)
    }
}

/// Keep the same publication policy and PQSB reserve even when
/// a single small OP_RETURN suffices. No data rewards or reveal are needed.
pub(crate) fn commitment_outputs(
    source: &Coin,
    reserve: [u8; 32],
    service: Option<[u8; 32]>,
    anchor: &[u8],
) -> Result<Vec<TxOut>> {
    let from = destination(&source.output)?;
    ensure!(from != reserve, "reused destination");
    ensure!(anchor.len() <= 80, "oversized commitment");
    let mut outputs = vec![pay(reserve, 0)];
    if let Some(address) = service {
        ensure!(from != address && reserve != address, "reused destination");
        outputs.push(pay(address, SERVICE));
    }
    outputs.push(data(anchor.to_vec())?);
    let budget = crate::pqsb::fee(&outputs) + u64::from(service.is_some()) * SERVICE;
    let amount = source
        .sats()
        .checked_sub(budget)
        .context("unfunded anchor")?;
    ensure!(amount > 0, "empty reserve");
    outputs[0] = pay(reserve, amount);
    Ok(outputs)
}

impl Measurement {
    pub fn read(path: impl AsRef<Path>) -> Result<Self> {
        round::read(path.as_ref())
    }

    /// The caller fixes the experiment. No proof, registry or archive
    /// supplied by the node gets to select another verification policy.
    pub fn verify(
        &self,
        workload: Workload,
        profile: Root,
        publisher: Publisher,
        publication: Option<(Carrier, Padding)>,
        availability: Availability,
        archive: &[u8],
    ) -> Result<Verified> {
        let carrier = publication.map(|(kind, _)| kind);
        let count = workload.count();
        ensure!((1..=MAX_BATCH_SPENDS).contains(&count));
        ensure!(self.synthetic_deposits.len() == count * workload.inputs());
        let deposits = credits(&self.synthetic_deposits)?;
        let credit_recovery = match workload {
            Workload::IssueAndPay(_, kind, _) => kind,
            Workload::Payments(_) | Workload::Combine(_) => DepositKind::Encrypted,
        };
        ensure!(
            deposits.iter().all(|d| d.memo.kind() == credit_recovery),
            "unexpected credit recovery policy"
        );
        let ledger = open(&deposits)?;
        let credit_frames = if workload.includes_credits() {
            ensure!(
                availability == Availability::Full,
                "opening requires complete history"
            );
            PaymentWindow::credit_frames(&deposits)?
        } else {
            vec![]
        };
        let node = RegtestNode::import(Engine::Stock, &self.blocks)?;
        let blocks = Chain::decode(&self.blocks)?;
        let (funding, published) = blocks
            .split_at_checked(COINBASE_MATURITY as usize + 1)
            .context("missing mature funding")?;
        ensure!(funding.iter().all(|b| b.txdata.len() == 1));
        let source = Coin::at(&funding[0].txdata[0], 0)?;
        let txs = published
            .iter()
            .map(|b| {
                ensure!(b.txdata.len() == 2, "unexpected publication block");
                Ok(b.txdata[1].clone())
            })
            .collect::<Result<Vec<_>>>()?;
        let parent = txs.first().context("missing publication parent")?;
        let service = publisher.paid().then(|| Coin::at(parent, 1)).transpose()?;
        let reserve = Coin::at(parent, 0)?;
        let recipient = service
            .as_ref()
            .map(|coin| destination(&coin.output))
            .transpose()?;
        let (payload, capacity, outputs) = match publication {
            Some((expected, padding)) => {
                let terms = Terms::new(1, 0, 1, Layout::from_parent(parent)?)?;
                let plan = WitnessPlan::read(terms, &txs)?;
                let suffix = plan
                    .bytes()
                    .strip_prefix(credit_frames.as_slice())
                    .context("incorrect published credits")?;
                let wire = availability.unpad(suffix)?;
                ensure!(
                    padding.row(expected, credit_frames.len() + wire.len(), publisher)?
                        == terms.layout,
                    "wrong carrier or width"
                );
                let outputs = plan.parent_outputs(0, &source, reserve.output.clone(), recipient)?;
                (wire.to_vec(), terms.capacity(), outputs)
            }
            None => {
                ensure!(
                    availability == Availability::Commitment && txs.len() == 1,
                    "expected one anchor"
                );
                let anchor = read_data(parent)?;
                let outputs =
                    commitment_outputs(&source, destination(&reserve.output)?, recipient, anchor)?;
                (anchor.to_vec(), anchor.len(), outputs)
            }
        };
        let parent_fee = verify_payment(&source, parent, &outputs)?;
        ensure!(node.unspent(&reserve)?);
        if let Some(coin) = service {
            ensure!(node.unspent(&coin)? && coin.sats() == publisher.charge());
        }
        for n in publisher.first()..parent.output.len() {
            ensure!(!node.unspent(&Coin::at(parent, n)?)?, "unspent data output");
        }
        node.stop()?;
        let paid = source
            .sats()
            .checked_sub(reserve.sats())
            .and_then(|s| s.checked_sub(publisher.charge()))
            .context("wrong publication value")?;
        let vbytes = txs.iter().map(Transaction::vsize).sum::<usize>();
        // The parent pays the conservative maximum witness quote.
        ensure!(paid == parent_fee + RATE * (vbytes - parent.vsize()) as u64);
        // A separate light reader gets all headers and selects its own
        // transactions. Require the same bytes and the real completion
        // height, even with a detached archive or a direct commitment.
        let mut index = Index::new(
            Network::Regtest,
            Checkpoint {
                hash: genesis_block(Network::Regtest).block_hash(),
                height: 0,
            },
            [],
        )?;
        let (last, before) = blocks.split_last().context("no blocks")?;
        for block in before {
            index.append(block)?;
        }
        let id = parent.compute_txid();
        let read = |chain: &crate::index::Verified| {
            if workload.includes_credits() {
                chain.published_after_credits(id, &deposits)
            } else {
                chain.published_window(id, availability)
            }
        };
        ensure!(
            read(&index.verify(Network::Regtest, index.tip()?)?).is_err(),
            "premature publication"
        );
        index.append(last)?;
        let trusted = Checkpoint {
            height: u32::try_from(blocks.len())?,
            hash: last.block_hash(),
        };
        let chain = index.verify(Network::Regtest, trusted)?;
        let indexed = read(&chain)?;
        if workload.includes_credits() {
            ensure!(chain.published_window(id, availability).is_err());
            let mut wrong = deposits.clone();
            wrong[0].sats += 1;
            ensure!(chain.published_after_credits(id, &wrong).is_err());
        }
        ensure!(
            indexed.bytes() == payload
                && indexed.carrier() == carrier
                && indexed.position().height == trusted.height,
            "index disagrees with node"
        );
        let mut book = PaymentBook::new(
            ledger,
            Position {
                height: 1,
                index: 1,
            },
            0,
        );
        if availability != Availability::Full {
            ensure!(
                indexed.apply(&mut book, &[]).is_err() && book.ledger().spent_count() == 0,
                "missing archive advanced the ledger"
            );
        }
        let window = indexed.apply(&mut book, archive)?;
        let ledger = book.into_ledger();
        if availability != Availability::Full {
            let pieces = availability.publish(&window)?.shards()?;
            let mut offline = PaymentBook::new(
                open(&deposits)?,
                Position {
                    height: 1,
                    index: 1,
                },
                0,
            );
            ensure!(
                indexed
                    .apply_shards(&mut offline, &pieces[1], &pieces[1])
                    .is_err()
            );
            ensure!(offline.ledger().spent_count() == 0);
            indexed.apply_shards(&mut offline, &pieces[1], &pieces[2])?;
            ensure!(offline.ledger().tree().root() == ledger.tree().root());
        }
        let [
            Envelope::AggBatch {
                proof, verifier_id, ..
            },
        ] = window.groups.as_slice()
        else {
            anyhow::bail!("expected one aggregate")
        };
        let width = crate::statement::width(count)?;
        let shape = if workload.inputs() == 1 {
            crate::agg::Shape::Transfer
        } else {
            crate::agg::Shape::CombinedTransfer
        };
        let pin = crate::chain::verifier(profile, shape, count)?;
        ensure!(*verifier_id == crate::ledger::agg_verifier_id(profile, shape, width, pin));
        let proof_size = proof.len();
        let native = profile.decode(proof)?;
        let native_size = native.len();
        ensure!(profile.encode(native.into_owned())? == *proof);
        ensure!(window.len() == count);
        ensure!(
            window
                .spends()
                .all(|s| 1 + usize::from(s.second_nullifier.is_some()) == workload.inputs())
        );
        let delivery_bytes = window
            .spends()
            .flat_map(|s| &s.notes)
            .map(|n| n.memo.wire_len())
            .sum::<usize>();
        let delivery = workload.delivery();
        ensure!(delivery_bytes == 2 * count * delivery.bytes());
        ensure!(
            ledger.spent_count() == deposits.len()
                && ledger.balance() == OPENING * deposits.len() as u64
        );
        let report = Report {
            scope: "publication only, synthetic credits",
            profile,
            publisher,
            carrier,
            padding: publication.map(|(_, padding)| padding),
            availability,
            transfers: count,
            inputs: deposits.len(),
            published_credits: if workload.includes_credits() {
                deposits.len()
            } else {
                0
            },
            credit_recovery,
            credit_bytes: credit_frames.len(),
            native_proof_bytes: native_size,
            proof_bytes: proof_size,
            delivery,
            delivery_bytes,
            window_bytes: window.encode()?.len(),
            on_chain_bytes: credit_frames.len() + payload.len(),
            archive_bytes: archive.len(),
            padded_bytes: capacity,
            parent_vbytes: parent.vsize(),
            reveals: txs.len() - 1,
            reveal_vbytes: vbytes - parent.vsize(),
            vbytes,
            miner_sats: paid,
            service_sats: publisher.charge(),
            note_root: hex::encode(ledger.tree().root()),
            tip: blocks.last().context("no blocks")?.block_hash(),
        };
        Ok(Verified {
            ledger,
            window,
            report,
            deposits,
            data_outputs: outputs[publisher.first()..].to_vec(),
        })
    }
}
