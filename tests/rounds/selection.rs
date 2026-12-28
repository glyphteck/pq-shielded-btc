//! Exercise actual wallet choices on published orders without spending or
//! proving. Only this test process can see all the synthetic amounts at once.
use super::*;
use crate::memo::NoteBudget;
use std::fs;

// The selectors read only the values. No witness from here can be spent.
fn inbox(values: &[u64]) -> Inbox {
    Inbox {
        notes: values
            .iter()
            .map(|&value| InputNote {
                value,
                sk: [0; 32],
                blinding: [0; 32],
                path: vec![],
            })
            .collect(),
        data: vec![],
    }
}

struct Selected {
    windows: Vec<[usize; 2]>,
    payouts: Vec<(u64, bool)>,
}

fn example(path: &Path) -> Result<Selected> {
    let plan = Plan::read(path)?;
    let mut wallets: Vec<_> = plan.wallets.iter().map(|_| Wallet::new()).collect();
    wallets.sort_unstable_by_key(Wallet::owner);
    let directory = Directory {
        invoices: wallets
            .iter()
            .zip(&plan.wallets)
            .map(|(wallet, role)| Invoice::from_wallet(wallet, role.deposit_sats))
            .collect(),
        plan,
    };
    let plan = &directory.plan;
    let (terms, schedule) = plan.schedule()?;
    let mut instructions = Vec::new();
    let mut balances = Vec::new();
    for (slot, wallet) in wallets.iter().enumerate() {
        ensure!(
            plan.instructions(path, slot).symlink_metadata()?.is_file(),
            "expected a test order"
        );
        let deposit = plan.wallets[slot].deposit_sats;
        instructions.push(Instructions::load(
            directory.clone(),
            path,
            wallet,
            deposit,
        )?);
        balances.push(if deposit > 0 { vec![deposit] } else { vec![] });
    }
    let principal = balances.iter().flatten().sum::<u64>();
    let mut windows = Vec::new();
    for (step, &width) in plan.windows.iter().enumerate() {
        let live = balances.iter().map(Vec::len).sum();
        let mut incoming = vec![vec![]; wallets.len()];
        let mut counts = [0usize; 2];
        for (slot, wallet) in instructions.iter().enumerate() {
            let own = &mut balances[slot];
            let Some(selected) = wallet.payment_inputs(step, live, inbox(own))? else {
                continue;
            };
            counts[selected.len() - 1] += 1;
            let budget = NoteBudget::for_payments(&wallet.targets(step)?, 0)?;
            let change = budget.change(selected.iter().map(|n| n.value).sum())?;
            for input in selected {
                let index = own
                    .iter()
                    .position(|&n| n == input.value)
                    .context("missing input")?;
                own.remove(index);
            }
            if change > 0 {
                own.push(change);
            }
            for order in &wallet.orders[step] {
                incoming[plan.slot(&order.to)?].push(order.sats);
            }
        }
        ensure!(counts.iter().sum::<usize>() == width, "wrong window width");
        ensure!(
            counts
                .iter()
                .all(|&n| n == 0 || n >= plan.minimum_groups.transfers),
            "distinctive payment inputs"
        );
        let expected = schedule.advance(step, live, counts)?;
        windows.push(counts);
        for ((notes, received), wallet) in balances.iter_mut().zip(incoming).zip(&instructions) {
            notes.extend(received);
            wallet.limits.amount(notes.iter().sum())?;
        }
        ensure!(
            balances.iter().map(Vec::len).sum::<usize>() == expected,
            "note count"
        );
        ensure!(
            balances.iter().flatten().sum::<u64>() == principal,
            "payment imbalance"
        );
    }
    let live = balances.iter().map(Vec::len).sum();
    let mut claims = Vec::new();
    let capacity = terms.withdrawal_slots(live, plan.windows.iter().copied())?;
    for (slot, wallet) in instructions.iter().enumerate() {
        let (payouts, frames) = wallet.withdrawal_plan(live, principal, &inbox(&balances[slot]))?;
        ensure!(
            frames == capacity && payouts.amounts().len() <= frames,
            "unequal frame budget"
        );
        claims.extend(payouts.classes().map(|class| (slot, class)));
    }
    ensure!(claims.len() == terms.exits, "wrong payout count");
    plan.minimum_groups.closing(
        live,
        wallets.len(),
        terms.exits,
        principal,
        claims.iter().map(|&(_, class)| class),
        0,
    )?;
    ensure!(
        claims.iter().map(|(_, (amount, _))| *amount).sum::<u64>() == principal,
        "withdrawal imbalance"
    );
    for (slot, class) in &claims {
        let matches = claims.iter().filter(|(_, other)| other == class);
        ensure!(
            matches.clone().count() >= plan.minimum_groups.withdrawals,
            "withdrawal group"
        );
        let others = matches.filter(|(other, _)| other != slot).count();
        ensure!(
            others >= instructions[*slot].limits.min_other_withdrawals,
            "wallet minimum"
        );
    }
    let mut payouts: Vec<_> = claims.into_iter().map(|(_, class)| class).collect();
    payouts.sort_unstable();
    Ok(Selected { windows, payouts })
}

#[test]
fn published_examples_close_with_wallet_selection() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rounds");
    ensure!(
        root.symlink_metadata()?.is_dir(),
        "expected a test directory"
    );
    let mut checked = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.path().join("round.json").try_exists()? {
            let path = entry.path();
            ensure!(
                path.join("round.json").symlink_metadata()?.is_file(),
                "expected a test plan"
            );
            example(&path).with_context(|| format!("checking {}", path.display()))?;
            checked += 1;
        }
    }
    ensure!(checked > 0, "missing test plans");
    Ok(())
}

// The receipt tests independently check the proofs. Here compare the
// published input counts and individual payouts, without addresses or keys.
#[test]
fn wallet_selection_matches_the_recorded_payments() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for &(name, plan, _) in crate::recordings::RECORDINGS {
        let selected = example(&root.join("tests/rounds").join(plan))?;
        let round = crate::StockRound::read(root.join("fixtures").join(format!("{name}.json")))?;
        let (_, publication) = Chain::confirmed(&round.blocks)?.publication()?;
        let recorded = Transcript::read(&publication.parts)?;
        let windows: Vec<_> = recorded
            .windows
            .iter()
            .map(|window| {
                let pairs = window
                    .spends()
                    .filter(|s| s.second_nullifier.is_some())
                    .count();
                [window.len() - pairs, pairs]
            })
            .collect();
        let mut payouts = Vec::new();
        for spend in recorded.withdrawals()? {
            payouts.push((claim(spend)?.sats, spend.second_nullifier.is_some()));
        }
        payouts.sort_unstable();
        assert_eq!(windows, selected.windows, "{name}");
        assert_eq!(payouts, selected.payouts, "{name}");
    }
    Ok(())
}
