//! The only real bitcoin cost here is witness publication. Initial credits
//! are synthetic. No wallet secret or private instruction goes into the file.
use super::*;
use crate::{
    agg::Root,
    availability::Availability,
    clearing::PaymentWindow,
    joint::Contribution,
    ledger::{DepositKind, Envelope, Ledger},
    memo::NoteSize,
    pqsb::verify_payment,
    trial::{Measurement, OPENING, Workload, credits, open},
    wallet::{IncomingView, Wallet},
};
use glyphteck_delivery::{
    local::encode,
    recovery::{Backup, Store},
};
use glyphteck_regtest::{Engine, RegtestNode, round};
use std::path::Path;
use zeroize::Zeroizing;

/// Exercise actual stock mempool policy separately from the offline price.
/// A fresh regtest subsidy pays each parent. No recorded coin is spent.
#[test]
#[ignore = "requires prepared PQSB signer and a trusted stock regtest bitcoind"]
fn stock_core_accepts_separate_publication_and_preserves_every_reserve() -> Result<()> {
    let recording = StockRound::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/regtest.json"
    ))?;
    let plan = WitnessPlan::from_recording(&recording)?;
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("witness-publication-regtest");
    Store::run("witness", &path, |store| publish(store, &plan).map(|_| ()))
}

fn publish(store: &Store, plan: &WitnessPlan) -> Result<Vec<String>> {
    use crate::pqsb::{Key, Purpose};
    use bitcoin::{Address, Network};

    store.remember("publication", &plan.digest(), || Ok(()))?;
    let mut owners = Vec::new();
    let mut addresses = Vec::new();
    for i in 0..plan.funders() {
        let owner = Key::issue(store, &format!("payer-{i}"), Purpose::Individual)?;
        addresses.push(Address::p2wsh(&owner.script, Network::Regtest));
        owners.push(owner);
    }
    let node = RegtestNode::matured(Engine::Stock, store, &addresses)?;
    let mut parents = Vec::new();
    let mut paid = 0;
    for (i, owner) in owners.into_iter().enumerate() {
        let source = Coin::at(&node.block(u32::try_from(i + 1)?)?.txdata[0], 0)?;
        let reserve = Key::issue(store, &format!("reserve-{i}"), Purpose::Joint)?;
        let service = plan
            .terms
            .layout
            .publisher()
            .paid()
            .then(|| Key::issue(store, &format!("service-{i}"), Purpose::Individual))
            .transpose()?;
        let principal = source
            .sats()
            .checked_sub(plan.cost_per_funder()?)
            .context("unfunded")?;
        let outputs = plan.parent_outputs(
            i,
            &source,
            pay(reserve.address(), principal),
            service.as_ref().map(|key| key.address()),
        )?;
        let tx = owner.sign(&source, outputs.clone())?;
        let fee = verify_payment(&source, &tx, &outputs)?;
        node.broadcast_and_mine(&tx, node.height()? + 1, fee)?;
        paid += fee;
        parents.push(tx);
    }
    let start = node.height()? + 1;
    let reveals = plan.reveals(&parents)?;
    let tail = reveals.last().unwrap().input.len();
    for reveal in reveals {
        let fee = plan.terms.layout.reveal_fee(reveal.input.len())?;
        node.broadcast_and_mine(&reveal, node.height()? + 1, fee)?;
        paid += fee;
    }
    ensure!(
        paid == (plan.cost_per_funder()? - plan.terms.layout.publisher().charge())
            * plan.funders() as u64
    );
    let scan = |chain: &RegtestNode| -> Result<Recovery> {
        let mut claims = Vec::new();
        for h in start..=chain.height()? {
            claims.extend(chain.block(h)?.txdata.into_iter().skip(1));
        }
        recover(plan.digest(), &parents, &claims)
    };
    let last = node.height()?;
    node.check_rollback(last, |short| {
        ensure!(matches!(scan(short)?, Recovery::Incomplete { missing } if missing.len() == tail));
        Ok(())
    })?;
    let Recovery::Complete(bytes) = scan(&node)? else {
        anyhow::bail!("missing reveal after reconnection")
    };
    ensure!(bytes == plan.bytes());
    for parent in &parents {
        for i in 0..parent.output.len() {
            ensure!(node.unspent(&Coin::at(parent, i)?)? == (i < plan.terms.layout.first()));
        }
    }
    println!("data publication alone paid {paid} miner sats, no bitcoin settlement");
    let blocks = node.blocks(last)?;
    node.stop()?;
    Ok(blocks)
}

impl Measurement {
    fn replay(
        &self,
        count: usize,
        profile: Root,
        carrier: Carrier,
        publisher: Publisher,
    ) -> Result<(Ledger, Vec<u8>)> {
        let checked = self.verify(
            Workload::Payments(count),
            profile,
            publisher,
            Some((carrier, Padding::Bucket)),
            crate::availability::Availability::Full,
            &[],
        )?;
        println!("{}", serde_json::to_string(&checked.report)?);
        Ok((checked.ledger, checked.window.encode()?))
    }
}

#[test]
#[ignore = "imports the two public measurements into stock regtest, no new proofs or keys"]
fn replay_public_transfer_measurements() -> Result<()> {
    for n in [8, 16] {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("fixtures/transfers-{n}.json"));
        round::read::<Measurement>(&path)?.replay(
            n,
            Root::Balanced,
            Carrier::P2wsh,
            Publisher::Service,
        )?;
    }
    Ok(())
}

#[test]
#[ignore = "expensive. generates proofs and signs a new regtest publication"]
fn measure_eight_encrypted_transfers_through_bitcoin_blocks() -> Result<()> {
    measure(
        Workload::Payments(8),
        Root::Balanced,
        Carrier::P2wsh,
        Publisher::Service,
    )
}

#[test]
#[ignore = "expensive. generates proofs and signs a new regtest publication"]
fn measure_sixteen_encrypted_transfers_through_bitcoin_blocks() -> Result<()> {
    measure(
        Workload::Payments(16),
        Root::Balanced,
        Carrier::P2wsh,
        Publisher::Service,
    )
}

#[test]
#[ignore = "expensive. generates compact proofs and signs a new regtest publication"]
fn measure_compact_eight() -> Result<()> {
    measure(
        Workload::Payments(8),
        Root::Compact,
        Carrier::P2wsh,
        Publisher::Service,
    )
}

/// Same payment count with two inputs each. Publish all opening records,
/// including the encrypted deposit memos, in this same commit and reveal.
#[test]
#[ignore = "expensive. proves paired spends and signs a complete issuer publication"]
fn measure_issued_eight() -> Result<()> {
    measure(
        Workload::IssueAndPay(8, DepositKind::Encrypted, NoteSize::Payment),
        Root::Compact,
        Carrier::Taproot,
        Publisher::Direct,
    )
}

#[test]
#[ignore = "fresh recipient and change proof with sixteen encrypted credits"]
fn measure_payment_change_eight() -> Result<()> {
    measure(
        Workload::IssueAndPay(8, DepositKind::Encrypted, NoteSize::PaymentChange),
        Root::Dense,
        Carrier::Taproot,
        Publisher::Direct,
    )
}

fn paired_layout(size: NoteSize) -> Result<(Root, Padding, &'static str)> {
    match size {
        NoteSize::Payment => Ok((Root::Compact, Padding::Bucket, "")),
        NoteSize::PaymentChange => Ok((Root::Dense, Padding::Tight, "tight-change-")),
        NoteSize::Attachment => anyhow::bail!("expected payment openings"),
    }
}

fn measure(
    workload: Workload,
    profile: Root,
    carrier: Carrier,
    publisher: Publisher,
) -> Result<()> {
    let count = workload.count();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    std::fs::create_dir_all(&root)?;
    let (expected, padding, variant) = paired_layout(workload.delivery())?;
    let prefix = if workload.includes_credits() {
        ensure!(expected == profile);
        format!("{variant}issued-")
    } else {
        match profile {
            Root::Balanced => "",
            Root::Compact => "compact-",
            Root::Dense => "dense-",
        }
        .to_owned()
    };
    let path = root.join(format!("{prefix}transfers-{count}.json"));
    ensure!(!path.try_exists()?, "move the earlier measurement first");
    Store::run("throughput", &path, |store| {
        let wallets = (0..2 * count)
            .map(|i| {
                let seed = store.record(&format!("wallet-{i}"), || {
                    Ok(Zeroizing::new(Wallet::new().backup().to_vec()))
                })?;
                Wallet::from_backup(&seed)
            })
            .collect::<Result<Vec<_>>>()?;
        let (senders, recipients) = wallets.split_at(count);
        let mut synthetic_deposits = Vec::new();
        let mut local = Vec::new();
        for (i, wallet) in senders
            .iter()
            .cycle()
            .take(count * workload.inputs())
            .enumerate()
        {
            let (bytes, derived) = store.remember(
                &format!("deposit-{i}"),
                &encode(&(wallet.owner(), OPENING, workload.includes_credits()))?,
                || {
                    // Match the exact same note commitment in both controls.
                    // Only the self-deposit recovery material changes.
                    if workload.includes_credits() {
                        let body = wallet.issue(OPENING, DepositKind::Derived)?;
                        let opening = wallet
                            .incoming_view()
                            .open_credit(&body)
                            .context("own credit")?;
                        let other = wallet.encrypt_credit(OPENING, opening.blinding)?;
                        ensure!(body.hidden == other.hidden);
                        Ok((
                            Envelope::Deposit(other).encode()?,
                            Some(Envelope::Deposit(body).encode()?),
                        ))
                    } else {
                        Ok((Envelope::Deposit(wallet.deposit(OPENING)?).encode()?, None))
                    }
                },
            )?;
            synthetic_deposits.push(hex::encode(bytes));
            if let Some(body) = derived {
                local.push(hex::encode(body));
            }
        }
        let total = OPENING * workload.inputs() as u64;
        let payment = |i: usize| total - OPENING + 20_000 + i as u64;
        let approved = credits(&synthetic_deposits)?;
        let mut ledger = open(&approved)?;
        let mut leaves = Vec::new();
        for (i, (sender, payee)) in senders.iter().zip(recipients).enumerate() {
            let request = encode(&(
                ledger.tree().root(),
                sender.owner(),
                payee.owner(),
                workload.delivery(),
                payment(i),
            ))?;
            let proof = store.remember(&format!("transfer-{i}"), &request, || {
                let destination = match workload.delivery() {
                    NoteSize::Payment => payee.delivery(None),
                    NoteSize::PaymentChange => payee.with_change(),
                    NoteSize::Attachment => anyhow::bail!("unexpected attachment"),
                };
                Contribution::new(sender.prove_local_transfer(
                    &ledger,
                    &[(destination, payment(i))],
                    0,
                )?)
            })?;
            leaves.push(proof.unpack()?);
        }
        let batch = crate::joint::remember(store, "batch", profile, leaves)?;
        let window = PaymentWindow::new(vec![batch])?;
        window.apply(&mut ledger, 2)?;
        let mut wire = if workload.includes_credits() {
            window.encode_with_credits(&approved)?
        } else {
            window.encode()?
        };
        let terms = Terms::new(1, 0, 1, padding.row(carrier, wire.len(), publisher)?)?;
        wire.resize(terms.capacity(), 0);
        let blocks = publish(store, &WitnessPlan::new(terms, wire)?)?;
        let recording = Measurement {
            synthetic_deposits,
            blocks,
        };
        let checked = recording.verify(
            workload,
            profile,
            publisher,
            Some((carrier, padding)),
            Availability::Full,
            &[],
        )?;
        println!("{}", serde_json::to_string(&checked.report)?);
        let confirmed = checked.ledger;
        ensure!(checked.window.encode()? == window.encode()?);
        ensure!(confirmed.tree().root() == ledger.tree().root());
        for (i, (sender, payee)) in senders.iter().zip(recipients).enumerate() {
            let backup = Backup::new(&payee.incoming_view().export_secret()?)?;
            let watch = IncomingView::from_backup(&backup)?;
            let notes = watch.history(&confirmed)?;
            ensure!(notes.len() == 1 && notes[0].opening.value == payment(i));
            ensure!(sender.scan(&confirmed)?.balance()? == total - payment(i));
        }
        if workload.includes_credits() {
            let mut alternate = open(&credits(&local)?)?;
            window.apply(&mut alternate, 2)?;
            ensure!(alternate.tree().root() == confirmed.tree().root());
            for wallet in &wallets {
                let view = IncomingView::from_backup(&Backup::new(
                    &wallet.incoming_view().export_secret()?,
                )?)?;
                let before = view.history(&confirmed)?;
                let after = view.history(&alternate)?;
                ensure!(before.len() == after.len());
                for (a, b) in before.iter().zip(after) {
                    ensure!(
                        a.opening == b.opening
                            && a.position == b.position
                            && a.commitment == b.commitment
                    );
                }
            }
            let output = root.join(format!("{variant}derived-credits.json"));
            if output.try_exists()? {
                ensure!(
                    round::read::<Vec<String>>(&output)? == local,
                    "other saved credits"
                );
            } else {
                round::save(&output, &local)?;
            }
        }
        round::save(&path, &recording)
    })
}

/// Hold the paired proof and carrier fixed to isolate just the cost of
/// putting the encrypted credits in Bitcoin rather than supplying them out of band.
#[test]
#[ignore = "signs a new publication with the proof made by measure_issued_eight"]
fn republish_combined_eight() -> Result<()> {
    paired_control(
        Workload::Combine(8),
        Carrier::Taproot,
        "combined-transfers-8.json",
    )
}

#[test]
#[ignore = "signs the identical proof with all self-derived credits"]
fn republish_derived_eight() -> Result<()> {
    paired_control(
        Workload::IssueAndPay(8, DepositKind::Derived, NoteSize::Payment),
        Carrier::Taproot,
        "derived-transfers-8.json",
    )
}

#[test]
#[ignore = "signs the paired encrypted credit control using only P2WSH"]
fn republish_issued_wsh_eight() -> Result<()> {
    paired_control(
        Workload::IssueAndPay(8, DepositKind::Encrypted, NoteSize::Payment),
        Carrier::P2wsh,
        "issued-p2wsh-transfers-8.json",
    )
}

#[test]
#[ignore = "signs the paired self-deposit control using only P2WSH"]
fn republish_derived_wsh_eight() -> Result<()> {
    paired_control(
        Workload::IssueAndPay(8, DepositKind::Derived, NoteSize::Payment),
        Carrier::P2wsh,
        "derived-p2wsh-transfers-8.json",
    )
}

#[test]
#[ignore = "signs the paired existing credit control using only P2WSH"]
fn republish_combined_wsh_eight() -> Result<()> {
    paired_control(
        Workload::Combine(8),
        Carrier::P2wsh,
        "combined-p2wsh-transfers-8.json",
    )
}

#[test]
#[ignore = "reuse the payment and change proof on P2WSH"]
fn republish_change_issued_p2wsh() -> Result<()> {
    paired_control(
        Workload::IssueAndPay(8, DepositKind::Encrypted, NoteSize::PaymentChange),
        Carrier::P2wsh,
        "tight-change-issued-p2wsh-transfers-8.json",
    )
}

#[test]
#[ignore = "reuse the payment and change proof with self-deposits"]
fn republish_change_derived_taproot() -> Result<()> {
    paired_control(
        Workload::IssueAndPay(8, DepositKind::Derived, NoteSize::PaymentChange),
        Carrier::Taproot,
        "tight-change-derived-transfers-8.json",
    )
}

#[test]
#[ignore = "reuse the payment and change proof with self-deposits on P2WSH"]
fn republish_change_derived_p2wsh() -> Result<()> {
    paired_control(
        Workload::IssueAndPay(8, DepositKind::Derived, NoteSize::PaymentChange),
        Carrier::P2wsh,
        "tight-change-derived-p2wsh-transfers-8.json",
    )
}

fn paired_control(workload: Workload, carrier: Carrier, output: &str) -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    let (profile, padding, variant) = paired_layout(workload.delivery())?;
    let batch = Measurement::read(root.join(format!("{variant}issued-transfers-8.json")))?;
    let synthetic_deposits =
        if matches!(workload, Workload::IssueAndPay(_, DepositKind::Derived, _)) {
            round::read(&root.join(format!("{variant}derived-credits.json")))?
        } else {
            batch.synthetic_deposits.clone()
        };
    let reference = batch.verify(
        Workload::IssueAndPay(8, DepositKind::Encrypted, workload.delivery()),
        profile,
        Publisher::Direct,
        Some((Carrier::Taproot, padding)),
        Availability::Full,
        &[],
    )?;
    publish_control(
        workload,
        (carrier, padding),
        output,
        profile,
        synthetic_deposits,
        reference,
    )
}

#[test]
#[ignore = "reuses the direct payment proof and signs a dense publication"]
fn republish_dense_eight() -> Result<()> {
    dense_control(
        Workload::Payments(8),
        (Carrier::Taproot, Padding::Bucket),
        "direct-taproot-",
        "dense-",
    )
}

#[test]
#[ignore = "reuses the paired payment proof with all self-derived credits"]
fn republish_dense_derived_eight() -> Result<()> {
    dense_control(
        Workload::IssueAndPay(8, DepositKind::Derived, NoteSize::Payment),
        (Carrier::Taproot, Padding::Bucket),
        "derived-",
        "dense-derived-",
    )
}

#[test]
#[ignore = "reuses the same paired proof and credits using only P2WSH"]
fn republish_dense_derived_p2wsh() -> Result<()> {
    dense_control(
        Workload::IssueAndPay(8, DepositKind::Derived, NoteSize::Payment),
        (Carrier::P2wsh, Padding::Bucket),
        "derived-",
        "dense-derived-p2wsh-",
    )
}

#[test]
#[ignore = "signs a tight direct payment publication on taproot"]
fn republish_tight_payments() -> Result<()> {
    dense_control(
        Workload::Payments(8),
        (Carrier::Taproot, Padding::Tight),
        "direct-taproot-",
        "tight-",
    )
}

#[test]
#[ignore = "signs a tight direct payment publication on P2WSH"]
fn republish_tight_payments_p2wsh() -> Result<()> {
    dense_control(
        Workload::Payments(8),
        (Carrier::P2wsh, Padding::Tight),
        "direct-taproot-",
        "tight-p2wsh-",
    )
}

#[test]
#[ignore = "signs a tight payment and derived credit publication on taproot"]
fn republish_tight_derived() -> Result<()> {
    dense_control(
        Workload::IssueAndPay(8, DepositKind::Derived, NoteSize::Payment),
        (Carrier::Taproot, Padding::Tight),
        "derived-",
        "tight-derived-",
    )
}

#[test]
#[ignore = "signs a tight payment and derived credit publication on P2WSH"]
fn republish_tight_derived_p2wsh() -> Result<()> {
    dense_control(
        Workload::IssueAndPay(8, DepositKind::Derived, NoteSize::Payment),
        (Carrier::P2wsh, Padding::Tight),
        "derived-",
        "tight-derived-p2wsh-",
    )
}

#[test]
#[ignore = "signs a tight payment and encrypted credit publication on taproot"]
fn republish_tight_issued() -> Result<()> {
    dense_control(
        Workload::IssueAndPay(8, DepositKind::Encrypted, NoteSize::Payment),
        (Carrier::Taproot, Padding::Tight),
        "issued-",
        "tight-issued-",
    )
}

#[test]
#[ignore = "signs a tight payment and encrypted credit publication on P2WSH"]
fn republish_tight_issued_p2wsh() -> Result<()> {
    dense_control(
        Workload::IssueAndPay(8, DepositKind::Encrypted, NoteSize::Payment),
        (Carrier::P2wsh, Padding::Tight),
        "issued-",
        "tight-issued-p2wsh-",
    )
}

fn dense_control(
    workload: Workload,
    publication: (Carrier, Padding),
    source: &str,
    target: &str,
) -> Result<()> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("{source}transfers-8.json"));
    let batch = Measurement::read(path)?;
    let reference = batch.verify(
        workload,
        Root::Compact,
        Publisher::Direct,
        Some((Carrier::Taproot, Padding::Bucket)),
        Availability::Full,
        &[],
    )?;
    publish_control(
        workload,
        publication,
        &format!("{target}transfers-8.json"),
        Root::Dense,
        batch.synthetic_deposits,
        reference,
    )
}

fn publish_control(
    workload: Workload,
    (carrier, padding): (Carrier, Padding),
    output: &str,
    profile: Root,
    synthetic_deposits: Vec<String>,
    reference: crate::trial::Verified,
) -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    let publisher = Publisher::Direct;
    let window = if profile == reference.report.profile {
        reference.window
    } else {
        ensure!(profile == Root::Dense);
        reference.dense_window()?
    };
    let mut wire = if workload.includes_credits() {
        window.encode_with_credits(&credits(&synthetic_deposits)?)?
    } else {
        window.encode()?
    };
    let terms = Terms::new(1, 0, 1, padding.row(carrier, wire.len(), publisher)?)?;
    wire.resize(terms.capacity(), 0);
    let plan = WitnessPlan::new(terms, wire)?;
    let path = root.join(output);
    ensure!(!path.try_exists()?, "move the earlier measurement first");
    Store::run("republish", &path, |store| {
        let recording = Measurement {
            synthetic_deposits,
            blocks: publish(store, &plan)?,
        };
        let checked = recording.verify(
            workload,
            profile,
            publisher,
            Some((carrier, padding)),
            Availability::Full,
            &[],
        )?;
        ensure!(window.encode()? == checked.window.encode()?);
        ensure!(reference.ledger.tree().root() == checked.ledger.tree().root());
        println!("{}", serde_json::to_string(&checked.report)?);
        round::save(&path, &recording)
    })
}

/// Publish exactly the first run's proof, notes and payment bodies without
/// keeping a wallet or doing any new proving. New funding and key for each run.
fn republish(
    source: &Path,
    path: &Path,
    profile: Root,
    carrier: Carrier,
    publisher: Publisher,
) -> Result<()> {
    let batch: Measurement = round::read(source)?;
    let count = batch.synthetic_deposits.len();
    let (reference, wire) = batch.replay(count, profile, Carrier::P2wsh, Publisher::Service)?;
    let terms = Terms::new(
        1,
        0,
        1,
        Padding::Bucket.row(carrier, wire.len(), publisher)?,
    )?;
    let mut bytes = wire.clone();
    bytes.resize(terms.capacity(), 0);
    let plan = WitnessPlan::new(terms, bytes)?;
    ensure!(!path.try_exists()?, "move the earlier measurement first");
    Store::run("republish", path, |store| {
        let blocks = publish(store, &plan)?;
        let recording = Measurement {
            synthetic_deposits: batch.synthetic_deposits.clone(),
            blocks,
        };
        let (ledger, decoded) = recording.replay(count, profile, carrier, publisher)?;
        ensure!(decoded == wire && reference.tree().root() == ledger.tree().root());
        round::save(path, &recording)
    })
}

#[test]
#[ignore = "signs a new data publication on stock regtest"]
fn republish_balanced_eight() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    republish(
        &root.join("fixtures/transfers-8.json"),
        &root.join("target/taproot-transfers-8.json"),
        Root::Balanced,
        Carrier::Taproot,
        Publisher::Service,
    )
}

#[test]
#[ignore = "signs a new data publication on stock regtest after measure_compact_eight"]
fn republish_compact_eight() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    republish(
        &root.join("compact-transfers-8.json"),
        &root.join("compact-taproot-transfers-8.json"),
        Root::Compact,
        Carrier::Taproot,
        Publisher::Service,
    )
}

#[test]
#[ignore = "signs a direct P2WSH publication on stock regtest after measure_compact_eight"]
fn republish_direct_eight() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    republish(
        &root.join("compact-transfers-8.json"),
        &root.join("direct-transfers-8.json"),
        Root::Compact,
        Carrier::P2wsh,
        Publisher::Direct,
    )
}

#[test]
#[ignore = "signs a direct taproot publication on stock regtest after measure_compact_eight"]
fn republish_direct_taproot_eight() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    republish(
        &root.join("compact-transfers-8.json"),
        &root.join("direct-taproot-transfers-8.json"),
        Root::Compact,
        Carrier::Taproot,
        Publisher::Direct,
    )
}

#[test]
#[ignore = "imports the four public recordings into stock regtest, no new proofs or keys"]
fn compare_public_carriers() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    for (profile, prefix) in [(Root::Balanced, ""), (Root::Compact, "compact-")] {
        let original: Measurement = round::read(&root.join(format!("{prefix}transfers-8.json")))?;
        let other: Measurement =
            round::read(&root.join(format!("{prefix}taproot-transfers-8.json")))?;
        ensure!(original.synthetic_deposits == other.synthetic_deposits);
        let (left, a) = original.replay(8, profile, Carrier::P2wsh, Publisher::Service)?;
        let (right, b) = other.replay(8, profile, Carrier::Taproot, Publisher::Service)?;
        ensure!(a == b && left.tree().root() == right.tree().root());
    }
    Ok(())
}

fn anchor(store: &Store, payload: &[u8], publisher: Publisher) -> Result<Vec<String>> {
    use crate::pqsb::{Key, Purpose};
    use bitcoin::{Address, Network};
    store.remember("commitment", payload, || Ok(()))?;
    let owner = Key::issue(store, "payer", Purpose::Individual)?;
    let address = Address::p2wsh(&owner.script, Network::Regtest);
    let node = RegtestNode::matured(Engine::Stock, store, &[address])?;
    let source = Coin::at(&node.block(1)?.txdata[0], 0)?;
    let reserve = Key::issue(store, "reserve", Purpose::Joint)?;
    let service = publisher
        .paid()
        .then(|| Key::issue(store, "service", Purpose::Individual))
        .transpose()?;
    let outputs = crate::trial::commitment_outputs(
        &source,
        reserve.address(),
        service.as_ref().map(|key| key.address()),
        payload,
    )?;
    let tx = owner.sign(&source, outputs.clone())?;
    let paid = verify_payment(&source, &tx, &outputs)?;
    let height = node.height()? + 1;
    node.broadcast_and_mine(&tx, height, paid)?;
    let reserve = Coin::at(&tx, 0)?;
    node.check_rollback(height, |short| {
        ensure!(short.unspent(&source)? && !short.unspent(&reserve)?);
        Ok(())
    })?;
    ensure!(node.unspent(&reserve)? && !node.unspent(&source)?);
    let blocks = node.blocks(height)?;
    node.stop()?;
    Ok(blocks)
}

fn external(carrier: Option<Carrier>, publisher: Publisher, file: &str) -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    let path = root.join(file);
    ensure!(!path.try_exists()?, "move the earlier recording first");
    let batch = Measurement::read(root.join("compact-transfers-8.json"))?;
    let count = batch.synthetic_deposits.len();
    let reference = batch.verify(
        Workload::Payments(count),
        Root::Compact,
        Publisher::Service,
        Some((Carrier::P2wsh, Padding::Bucket)),
        Availability::Full,
        &[],
    )?;
    let mode = if carrier.is_some() {
        Availability::DetachedProofs
    } else {
        Availability::Commitment
    };
    let parts = mode.publish(&reference.window)?;
    Store::run("external", &path, |store| {
        let blocks = if let Some(carrier) = carrier {
            let mut bytes = parts.on_chain.clone();
            let terms = Terms::new(
                1,
                0,
                1,
                Padding::Bucket.row(carrier, bytes.len(), publisher)?,
            )?;
            bytes.resize(terms.capacity(), 0);
            publish(store, &WitnessPlan::new(terms, bytes)?)?
        } else {
            anchor(store, &parts.on_chain, publisher)?
        };
        let recording = Measurement {
            synthetic_deposits: batch.synthetic_deposits.clone(),
            blocks,
        };
        let checked = recording.verify(
            Workload::Payments(count),
            Root::Compact,
            publisher,
            carrier.map(|kind| (kind, Padding::Bucket)),
            mode,
            &parts.archive,
        )?;
        ensure!(checked.window.encode()? == reference.window.encode()?);
        ensure!(reference.ledger.tree().root() == checked.ledger.tree().root());
        println!("{}", serde_json::to_string(&checked.report)?);
        round::save(&path, &recording)
    })
}

#[test]
#[ignore = "signs a PQSB commitment on stock regtest after measure_compact_eight"]
fn publish_commitment_eight() -> Result<()> {
    external(None, Publisher::Service, "commitment-transfers-8.json")
}

#[test]
#[ignore = "signs a P2WSH publication on stock regtest after measure_compact_eight"]
fn publish_detached_eight() -> Result<()> {
    external(
        Some(Carrier::P2wsh),
        Publisher::Service,
        "detached-transfers-8.json",
    )
}

#[test]
#[ignore = "signs a taproot publication on stock regtest after measure_compact_eight"]
fn publish_detached_taproot_eight() -> Result<()> {
    external(
        Some(Carrier::Taproot),
        Publisher::Service,
        "detached-taproot-transfers-8.json",
    )
}

#[test]
#[ignore = "signs three direct external-data variants after measure_compact_eight"]
fn publish_direct_external_eight() -> Result<()> {
    external(
        None,
        Publisher::Direct,
        "direct-commitment-transfers-8.json",
    )?;
    external(
        Some(Carrier::P2wsh),
        Publisher::Direct,
        "direct-detached-transfers-8.json",
    )?;
    external(
        Some(Carrier::Taproot),
        Publisher::Direct,
        "direct-detached-taproot-transfers-8.json",
    )
}

/// No daemon, signer or new proofs. Exercise archive transport using the
/// actual public proof and spend bodies in both odd and even byte lengths.
#[test]
fn archive_roundtrip_and_one_outage() -> Result<()> {
    let sample = Measurement::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/transfers-8.json"
    ))?;
    let blocks = crate::chain::Chain::decode(&sample.blocks)?;
    let txs = blocks
        .iter()
        .flat_map(|b| b.txdata.iter().skip(1))
        .cloned()
        .collect::<Vec<_>>();
    let terms = Terms::new(1, 0, 1, Layout::from_parent(&txs[0])?)?;
    let plan = WitnessPlan::read(terms, &txs)?;
    let bytes = Availability::Full.unpad(plan.bytes())?;
    let window = Availability::Full.restore(bytes, &[])?;
    for mode in [Availability::DetachedProofs, Availability::Commitment] {
        let parts = mode.publish(&window)?;
        let payload = &parts.on_chain;
        let mut archive = parts.archive.clone();
        ensure!(mode.restore(payload, &archive)?.encode()? == bytes);
        ensure!(mode.restore(payload, &[]).is_err());
        archive[12] ^= 1;
        ensure!(mode.restore(payload, &archive).is_err());
        let mut altered = payload.clone();
        altered[10] ^= 1;
        ensure!(mode.restore(&altered, &parts.archive).is_err());
        ensure!(Availability::Full.restore(payload, &parts.archive).is_err());
        let shards = parts.shards()?;
        for i in 0..3 {
            let a = &shards[i];
            let b = &shards[(i + 1) % 3];
            ensure!(mode.recover(payload, a, b)?.encode()? == bytes);
            ensure!(mode.recover(payload, b, a)?.encode()? == bytes);
            ensure!(mode.recover(payload, a, a).is_err());
            let mut wrong = b.clone();
            wrong[5] ^= 1;
            ensure!(mode.recover(payload, a, &wrong).is_err());
            ensure!(mode.recover(payload, a, &b[1..]).is_err());
        }
        if mode == Availability::DetachedProofs {
            let mut padded = payload.clone();
            padded.resize(padded.len() + 7, 0);
            ensure!(mode.unpad(&padded)? == payload);
            *padded.last_mut().unwrap() = 1;
            ensure!(mode.unpad(&padded).is_err());
        }
    }
    Ok(())
}
