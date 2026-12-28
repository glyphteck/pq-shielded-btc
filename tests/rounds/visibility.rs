use super::*;

#[test]
fn plans_decline_impossible_minimums_before_funding() -> Result<()> {
    let base: crate::Plan = serde_json::from_str(include_str!("batch/round.json"))?;
    base.terms()?;
    for (deposits, transfers, withdrawals) in [
        (4, 2, 4),
        (3, 3, 4),
        (3, 2, 5),
        (0, 1, 1),
        (1, 0, 1),
        (1, 1, 0),
    ] {
        let mut plan = base.clone();
        plan.minimum_groups = MinimumGroupSizes {
            deposits,
            transfers,
            withdrawals,
        };
        assert!(plan.terms().is_err());
    }
    let mut distinctive = base;
    distinctive.wallets[0].deposit_sats += 1;
    assert!(distinctive.terms().is_err());
    Ok(())
}

#[test]
fn plan_checks_reachable_note_counts_and_payout_totals() -> Result<()> {
    let rules = MinimumGroupSizes {
        deposits: 1,
        transfers: 1,
        withdrawals: 2,
    };
    // Five live notes force a lone single-input payout. Six allow three pairs.
    assert!(rules.plan([200_000; 3].into_iter(), &[2], 3).is_err());
    rules.plan([200_000; 3].into_iter(), &[3], 3)?;
    // No two classes of three fit. Three identical payouts must use every sat.
    let mut plan: crate::Plan = serde_json::from_str(include_str!("receipts/round.json"))?;
    plan.terms()?;
    plan.wallets[0].deposit_sats += 1;
    assert!(plan.terms().is_err());
    Ok(())
}

#[test]
fn totals_must_fit_the_sizes_of_the_amount_groups() -> Result<()> {
    let rules = MinimumGroupSizes {
        deposits: 1,
        transfers: 1,
        withdrawals: 2,
    };
    // Two singles and two pairs require two even subtotals. This is
    // knowable at agreement, before any wallet's note amounts are known.
    rules.plan([300_000; 4].into_iter(), &[2], 4)?;
    assert!(
        rules
            .plan([300_000, 300_000, 300_000, 300_001].into_iter(), &[2], 4)
            .is_err()
    );

    // Three singles plus two pairs can have an odd total. Once the
    // wallet knows the single, the two pairs must divide the remainder.
    let can_close = |total| rules.closing(7, 4, 5, total, [(100_001, false)].into_iter(), 1);
    can_close(1_300_003)?;
    assert!(can_close(1_300_004).is_err());

    // Three payouts at this amount leave no room for a new amount.
    let two_ours = |total| rules.closing(8, 4, 4, total, [(300_000, true); 2].into_iter(), 1);
    two_ours(1_200_000)?;
    assert!(two_ours(1_200_002).is_err());
    Ok(())
}

#[test]
fn any_real_single_and_pair_group_totals_pass_the_divisibility_check() {
    // Enumerate every possible group size by assigning that many of a
    // given input count one extra sat. Include missing input counts.
    for floor in 1..=5 {
        let rules = MinimumGroupSizes {
            deposits: 1,
            transfers: 1,
            withdrawals: floor,
        };
        let totals = |n: usize| {
            (0..=n)
                .filter(move |&k| [k, n - k].into_iter().all(|v| v == 0 || v >= floor))
                .map(move |k| 100_000 * n as u64 + k as u64)
        };
        for singles in 0..=12 {
            for pairs in 0..=12 {
                for s in totals(singles) {
                    for p in totals(pairs) {
                        assert!(rules.permits_total([singles, pairs], s + p));
                    }
                }
            }
        }
    }
}

#[test]
fn wallets_use_the_remaining_schedule_to_select_inputs() -> Result<()> {
    let rules = MinimumGroupSizes {
        deposits: 2,
        transfers: 2,
        withdrawals: 4,
    };
    // Six live notes. Both senders must add a note to finish with four
    // matching pairs, even if they could pay using two of their own.
    let short = rules.plan([200_000; 3].into_iter(), &[3, 2], 4)?;
    assert_eq!(short.inputs(1, 6, 3, true)?, Some(Inputs::One));
    // Eight live notes. Neither sender may increase the live count.
    let full = rules.plan([200_000; 4].into_iter(), &[4, 2], 4)?;
    assert_eq!(full.inputs(1, 8, 2, true)?, Some(Inputs::Two));
    assert!(full.inputs(1, 8, 1, true).is_err());
    assert_eq!(full.inputs(1, 8, 4, false)?, None);
    assert!(full.inputs(1, 8, 5, false).is_err());
    assert!(full.inputs(1, 8, 7, true).is_err());
    assert!(full.inputs(2, 8, 2, true).is_err());
    Ok(())
}

#[test]
fn individually_possible_choices_can_fail_together() -> Result<()> {
    let rules = MinimumGroupSizes {
        deposits: 2,
        transfers: 1,
        withdrawals: 2,
    };
    let schedule = rules.plan([400_000, 400_000, 0, 0].into_iter(), &[2, 2], 4)?;
    let live = schedule.advance(0, 2, [2, 0])?;
    assert_eq!(live, 4);
    assert_eq!(schedule.inputs(1, live, 2, true)?, Some(Inputs::Either));
    // The mixed window meets the transfer rule, but would force one
    // distinctive two-input withdrawal when closing the five live notes.
    assert!(schedule.advance(1, live, [1, 1]).is_err());
    assert!(schedule.advance(1, live, [1, 0]).is_err());
    assert_eq!(schedule.advance(1, live, [2, 0])?, 6);
    assert_eq!(schedule.advance(1, live, [0, 2])?, 4);

    // Each amount could have a partner. Together, two are unique even
    // though the principal and number of consumed notes are both exact.
    let claims = [100_000, 200_000, 200_000, 300_000].map(|sats| (sats, false));
    for claim in claims {
        rules.closing(4, 4, 4, 800_000, [claim].into_iter(), 1)?;
    }
    let check = |all: [(u64, bool); 4]| rules.closing(4, 4, 4, 800_000, all.into_iter(), 0);
    assert!(check(claims).is_err());
    check([(200_000, false); 4])?;
    assert!(check([(200_001, false); 4]).is_err());
    assert!(check([(200_000, true); 4]).is_err());
    assert!(check([(1, false), (1, false), (399_999, false), (399_999, false)]).is_err());
    Ok(())
}

#[test]
fn backward_schedule_agrees_with_enumerating_small_public_histories() {
    // Independent forward enumeration. One deposit per wallet, no amounts
    // that obstruct equal splits, and a third window after the choice.
    for deposits in 2..=4usize {
        for floor in 1..=2 {
            for exits in 2..=6 {
                for last in 1..=3 {
                    let rules = MinimumGroupSizes {
                        deposits: 1,
                        transfers: floor,
                        withdrawals: floor,
                    };
                    let widths = [2, 2, last];
                    let mut possible = BTreeSet::from([deposits]);
                    for (step, width) in widths.into_iter().enumerate() {
                        let mut next = BTreeSet::new();
                        for &before in &possible {
                            for pairs in 0..=width {
                                let singles = width - pairs;
                                if (step == 0 && pairs != 0)
                                    || singles + pairs * 2 > before
                                    || (singles != 0 && singles < floor)
                                    || (pairs != 0 && pairs < floor)
                                {
                                    continue;
                                }
                                next.insert(before - (singles + pairs * 2) + 2 * width);
                            }
                        }
                        possible = next;
                    }
                    let expected = (0..=exits).any(|pairs| {
                        let singles = exits - pairs;
                        singles <= 4
                            && (pairs == 0 || pairs >= floor)
                            && (singles == 0 || singles >= floor)
                            && possible.contains(&(singles + 2 * pairs))
                    });
                    let amounts = (0..4).map(|i| if i < deposits { 600_000 } else { 0 });
                    assert_eq!(
                        rules.plan(amounts, &widths, exits).is_ok(),
                        expected,
                        "{deposits} {widths:?} {floor} {exits}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_wallet_reserves_slots_for_other_matching_claims_before_proving() -> Result<()> {
    let rules = MinimumGroupSizes {
        deposits: 1,
        transfers: 1,
        withdrawals: 3,
    };
    let check = |sats, paired, others| {
        rules.closing(6, 2, 3, 1_200_000, [(sats, paired); 2].into_iter(), others)
    };
    check(400_000, true, 1)?;
    assert!(check(400_000, true, 2).is_err());
    assert!(check(399_999, true, 1).is_err());
    assert!(check(400_001, true, 1).is_err());
    assert!(check(400_000, false, 1).is_err());
    let mixed = MinimumGroupSizes {
        withdrawals: 2,
        ..rules
    };
    mixed.closing(
        6,
        4,
        4,
        1_200_000,
        [(200_000, false), (400_000, true)].into_iter(),
        1,
    )?;
    Ok(())
}

#[test]
fn same_amount_with_a_distinct_input_count_is_a_singleton() -> Result<()> {
    let minimum = MinimumGroupSizes {
        deposits: 2,
        transfers: 2,
        withdrawals: 3,
    };
    let mut public = PublicGroups {
        deposits: vec![2],
        transfers: vec![vec![2], vec![3]],
        withdrawals: sizes([(400u64, true); 3]),
    };
    public.check(minimum)?;
    for unique in [(400, false), (401, true)] {
        public.withdrawals = sizes([(400, true), unique, (400, true)]);
        assert_eq!(public.withdrawals, [1, 2]);
        assert!(public.check(minimum).is_err());
    }
    public.withdrawals = vec![3];
    public.transfers[1] = sizes([true, false, true]);
    assert!(public.check(minimum).is_err());
    public.transfers.clear();
    assert!(public.check(minimum).is_err());
    Ok(())
}

#[test]
fn empty_invoices_and_different_recovery_modes_do_not_enlarge_deposit_groups() {
    let minimum = MinimumGroupSizes {
        deposits: 2,
        transfers: 2,
        withdrawals: 2,
    };
    assert!(minimum.plan([100, 0, 0].into_iter(), &[2], 2).is_err());
    assert!(minimum.plan([100, 100, 0].into_iter(), &[2], 2).is_ok());
    assert!(
        minimum
            .check_deposits(&sizes([(100, true), (100, false)]))
            .is_err()
    );
    assert!(minimum.check_transfers(&[]).is_err());
    assert!(minimum.check_withdrawals(&[]).is_err());
}
