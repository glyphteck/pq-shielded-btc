//! Read the checked-in stock regtest recordings. One JSON report per run.
//! Supply a directory to check freshly generated recordings instead.
use anyhow::{Result, ensure};
use pq_shielded_btc::{
    agg::Root,
    availability::Availability,
    ledger::DepositKind,
    memo::NoteSize,
    trial::{Measurement, Workload},
    witness::{Carrier, Padding, Publisher},
};
use std::path::PathBuf;

fn main() -> Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let (sponsor, paths) = match args.as_slice() {
        [flag, rate, rest @ ..] if flag == "--sponsor" => {
            let rate = rate
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("expected sat/vB"))?
                .parse::<u64>()?;
            (Some(rate), rest)
        }
        [flag, ..] if flag == "--sponsor" => anyhow::bail!("expected --sponsor <higher sat/vB>"),
        _ => (None, args.as_slice()),
    };
    let root = match paths {
        [] => PathBuf::from("fixtures"),
        [directory] => PathBuf::from(directory),
        _ => anyhow::bail!("expected [--sponsor <higher sat/vB>] [recordings directory]"),
    };
    let check = |prefix: &str,
                 workload: Workload,
                 profile,
                 publisher,
                 carrier,
                 mode,
                 archive: &[u8]|
     -> Result<_> {
        let n = workload.count();
        let path = root.join(format!("{prefix}transfers-{n}.json"));
        let verified = Measurement::read(path)?
            .verify(workload, profile, publisher, carrier, mode, archive)?;
        if let Some(rate) = sponsor {
            if publisher == Publisher::Direct {
                println!("{}", serde_json::to_string(&verified.sponsored(rate)?)?);
            }
        } else {
            println!("{}", serde_json::to_string(&verified.report)?);
        }
        Ok(verified)
    };
    let full = Availability::Full;
    let service = Publisher::Service;
    let direct = Publisher::Direct;
    let detached = Availability::DetachedProofs;
    let wsh = Some((Carrier::P2wsh, Padding::Bucket));
    let tap = Some((Carrier::Taproot, Padding::Bucket));
    let tight_wsh = Some((Carrier::P2wsh, Padding::Tight));
    let tight_tap = Some((Carrier::Taproot, Padding::Tight));
    for (profile, prefix) in [(Root::Balanced, ""), (Root::Compact, "compact-")] {
        let base = check(
            prefix,
            Workload::Payments(8),
            profile,
            service,
            wsh,
            full,
            &[],
        )?;
        let wire = base.window.encode()?;
        let mut variants = vec![(format!("{prefix}taproot-"), service, tap, full)];
        if profile == Root::Compact {
            let packed = base.dense_window()?.encode()?;
            for (name, carrier) in [
                ("dense-", tap),
                ("tight-", tight_tap),
                ("tight-p2wsh-", tight_wsh),
            ] {
                let dense = check(
                    name,
                    Workload::Payments(8),
                    Root::Dense,
                    direct,
                    carrier,
                    full,
                    &[],
                )?;
                ensure!(dense.window.encode()? == packed);
                ensure!(dense.report.note_root == base.report.note_root);
            }
            variants.extend([
                ("direct-".into(), direct, wsh, full),
                ("direct-taproot-".into(), direct, tap, full),
            ]);
            for (label, publisher) in [("", service), ("direct-", direct)] {
                variants.extend([
                    (format!("{label}detached-"), publisher, wsh, detached),
                    (
                        format!("{label}detached-taproot-"),
                        publisher,
                        tap,
                        detached,
                    ),
                    (
                        format!("{label}commitment-"),
                        publisher,
                        None,
                        Availability::Commitment,
                    ),
                ]);
            }
        }
        for (name, publisher, carrier, mode) in variants {
            // Reuse the same public source for the independent archive.
            // The alternative blocks alone cannot recreate the missing data.
            let data = mode.publish(&base.window)?;
            let other = check(
                &name,
                Workload::Payments(8),
                profile,
                publisher,
                carrier,
                mode,
                &data.archive,
            )?;
            ensure!(
                wire == other.window.encode()? && base.report.note_root == other.report.note_root
            );
            ensure!(base.ledger.pool() == other.ledger.pool());
            if mode != full {
                let shards = data.shards()?;
                for i in 0..3 {
                    let recovered =
                        mode.recover(&data.on_chain, &shards[i], &shards[(i + 1) % 3])?;
                    ensure!(recovered.encode()? == wire);
                }
                ensure!(mode.restore(&data.on_chain, &[]).is_err());
            }
        }
    }
    check(
        "",
        Workload::Payments(16),
        Root::Balanced,
        service,
        wsh,
        full,
        &[],
    )?;
    let encrypted = Workload::IssueAndPay(8, DepositKind::Encrypted, NoteSize::Payment);
    let issued = check("issued-", encrypted, Root::Compact, direct, tap, full, &[])?;
    let wire = issued.window.encode()?;
    let derived = Workload::IssueAndPay(8, DepositKind::Derived, NoteSize::Payment);
    for (label, workload, carrier) in [
        ("issued-p2wsh-", encrypted, wsh),
        ("derived-", derived, tap),
        ("derived-p2wsh-", derived, wsh),
        ("combined-", Workload::Combine(8), tap),
        ("combined-p2wsh-", Workload::Combine(8), wsh),
    ] {
        let paired = check(label, workload, Root::Compact, direct, carrier, full, &[])?;
        ensure!(
            wire == paired.window.encode()? && issued.report.note_root == paired.report.note_root
        );
        ensure!(issued.ledger.pool() == paired.ledger.pool());
        if !matches!(workload, Workload::IssueAndPay(_, DepositKind::Derived, _)) {
            ensure!(issued.ledger.notes() == paired.ledger.notes());
        }
    }
    let packed = issued.dense_window()?.encode()?;
    for (label, carrier) in [
        ("tight-issued-", tight_tap),
        ("tight-issued-p2wsh-", tight_wsh),
    ] {
        let paired = check(label, encrypted, Root::Dense, direct, carrier, full, &[])?;
        ensure!(packed == paired.window.encode()?);
        ensure!(issued.report.note_root == paired.report.note_root);
    }
    Ok(())
}
