//! The same eight payments and one change balance. Public blocks reveal
//! the eventual payouts and fees. Private proofs stay with the participants.
use super::*;
use crate::{
    chain::Chain,
    channel::tests::{Branches, only_payment, pair, party, rejected_early},
    pqsb::{Key, Purpose, fee, verify_payment},
    single::SingleVerifier,
};
use bitcoin::{Address, Network};
use glyphteck_delivery::recovery::Store;
use glyphteck_regtest::{Engine, round};
use std::{collections::HashMap, path::Path, time::Instant};
use zeroize::Zeroizing;

const PAYOUTS: usize = 9;
const AMOUNT: u64 = 20_000;
const EXPIRY: u16 = 24;

#[path = "split_policy.rs"]
mod split_policy;

#[test]
fn cover_all_paths_and_charge_the_split_once() -> Result<()> {
    for n in 2usize..=16 {
        let members = (1..=n)
            .map(|i| Member {
                cosigner: pair().0,
                recipient: [i as u8; 32],
            })
            .collect::<Vec<_>>();
        let payer = Refund {
            key: pair().0,
            recovery: [0; 32],
        };
        for k in [0, 1, n / 2 + 1, usize::MAX] {
            ensure!(
                Plan::new(
                    Shape::Groups(k),
                    members.clone(),
                    vec![payer],
                    EXPIRY,
                    RootFee::Fixed
                )
                .is_err()
            );
        }
        for (shape, price) in Shape::layouts(n)
            .flat_map(|shape| [RootFee::Fixed, RootFee::Anchor].map(|fee| (shape, fee)))
        {
            let mut plan = Plan::new(shape, members.clone(), vec![payer], EXPIRY, price)?;
            let payouts = members
                .iter()
                .enumerate()
                .map(|(i, m)| Payout {
                    recipient: m.recipient,
                    sats: match shape {
                        Shape::TwoAmounts(_) if i < n / 2 => AMOUNT - 1,
                        Shape::TwoAmounts(_) => AMOUNT + 1,
                        _ => AMOUNT,
                    },
                })
                .collect::<Vec<_>>();
            let coin = Coin {
                point: OutPoint::null(),
                output: plan.funding(members[0], payer, n as u64 * AMOUNT)?,
            };
            let budget = plan.budget();
            assert_eq!(budget.anchor_sats, price.anchor_sats());
            assert_eq!(
                coin.sats(),
                n as u64 * AMOUNT + budget.all_fee_sats + budget.anchor_sats
            );
            let drafts = plan.closing_drafts(vec![coin], &payouts)?;
            assert_eq!(
                budget.guaranteed_other_payouts,
                match shape {
                    Shape::EqualGroups(k) => n / k - 1,
                    Shape::TwoAmounts(k) => n / (2 * k) - 1,
                    _ => 0,
                }
            );
            let anchors = drafts
                .iter()
                .flat_map(|d| &d.tx.output)
                .filter(|o| o.script_pubkey == ScriptBuf::new_p2a())
                .count();
            assert_eq!(anchors, usize::from(price == RootFee::Anchor));
            if let Some(anchor) = price.output() {
                assert_eq!(drafts[0].tx.output.last(), Some(&anchor));
            }
            assert_eq!(
                drafts.len(),
                match shape {
                    Shape::Flat => 1,
                    Shape::Binary => n - 1,
                    Shape::Groups(k) | Shape::EqualGroups(k) | Shape::TwoAmounts(k) => 1 + k,
                }
            );
            assert_eq!(budget.all_transactions, drafts.len());
            assert_eq!(
                budget.signatures,
                drafts.iter().map(|d| d.group.len()).sum::<usize>()
            );
            assert_eq!(budget.first.len(), n);
            // Count actual leaf outputs by following every signed template
            // independently. Include payments to anyone else on the path.
            let leaves = payouts
                .iter()
                .map(|p| pay(p.recipient, p.sats))
                .collect::<Vec<_>>();
            for (i, price) in budget.first.iter().enumerate() {
                let path = drafts
                    .iter()
                    .filter(|d| d.group.contains(&i))
                    .collect::<Vec<_>>();
                let visible = path
                    .iter()
                    .flat_map(|d| &d.tx.output)
                    .filter(|o| leaves.contains(o))
                    .count();
                assert_eq!(price.public_payouts(), visible);
                if let Shape::TwoAmounts(k) = shape {
                    assert_eq!(
                        matching_payouts(&payouts, &path.last().unwrap().tx, payouts[i])?,
                        budget.guaranteed_other_payouts
                    );
                    assert_eq!(budget.max_disclosed_amounts(), n / k);
                }
                // Independently follow unspent outputs in the concrete
                // transaction graph. Neither an anchor nor a consumed
                // intermediate output represents a remaining group.
                let mut sizes = Vec::new();
                for d in &path {
                    let id = d.tx.compute_txid();
                    for (vout, output) in d.tx.output.iter().enumerate() {
                        if output.script_pubkey == ScriptBuf::new_p2a() {
                            continue;
                        }
                        let point = OutPoint::new(id, u32::try_from(vout)?);
                        if path.iter().any(|s| s.tx.input[0].previous_output == point) {
                            continue;
                        }
                        if leaves.contains(output) {
                            sizes.push(1);
                        } else {
                            let group = drafts
                                .iter()
                                .find(|s| s.inputs[0].0.point == point)
                                .context("missing deferred group")?;
                            assert_eq!(group.inputs[0].0.output, *output);
                            sizes.push(group.group.len());
                        }
                    }
                }
                sizes.sort_unstable();
                assert_eq!(sizes.iter().sum::<usize>(), n);
                assert_eq!(price.visible_partition, sizes);
                assert_eq!(price.transactions, path.len());
                assert_eq!(price.fee_sats, path.iter().map(|d| d.fee).sum::<u64>());
                if let Shape::Groups(k) | Shape::EqualGroups(k) | Shape::TwoAmounts(k) = shape {
                    ensure!(price.transactions == 2 && (n / k..=n.div_ceil(k)).contains(&visible));
                }
            }
            let mut costs = 0;
            let mut seen = HashSet::new();
            for d in drafts {
                let id = d.tx.compute_txid();
                assert!(seen.insert(id));
                assert_eq!(
                    d.inputs[0].0.sats(),
                    d.fee + d.tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>()
                );
                costs += d.fee;
                assert!(!d.complete());
            }
            assert_eq!(costs, plan.split_fees());
            assert!(plan.funding(members[0], payer, u64::MAX).is_err());
            assert!(plan.funding(members[0], payer, 1).is_err());
            let wrong = Member {
                recipient: members[1].recipient,
                ..members[0]
            };
            assert!(plan.funding(wrong, payer, AMOUNT).is_err());
            for refunds in [
                vec![],
                vec![Refund {
                    key: members[0].cosigner,
                    ..payer
                }],
                vec![Refund {
                    recovery: [1; 32],
                    ..payer
                }],
            ] {
                assert!(Plan::new(shape, members.clone(), refunds, EXPIRY, price).is_err());
            }
            assert!(Plan::new(shape, members.clone(), vec![payer], 0, price).is_err());
        }
    }
    Ok(())
}

#[test]
fn mixed_amounts_need_two_collectable_decompositions_and_a_complete_pairing() -> Result<()> {
    let floor = (0..AMOUNT).find(|&s| check_collection(s).is_ok()).unwrap();
    assert!(!ambiguous_pair(floor, floor));
    assert!(!ambiguous_pair(floor, floor + 1));
    assert!(!ambiguous_pair(floor + 2, floor));
    assert!(ambiguous_pair(floor, floor + 3));
    assert!(ambiguous_pair(floor + 1, floor + 2));

    // Pairing the first two values would leave only equal bundles.
    let amounts = [1, 1, 2, 2, 3, 3, 3, 3];
    let mut payouts = amounts
        .into_iter()
        .enumerate()
        .map(|(i, n)| Payout {
            recipient: [i as u8; 32],
            sats: AMOUNT + n,
        })
        .collect::<Vec<_>>();
    let slots = [0, 1, 2, 3, 4, 5, 6, 7];
    let bundles = slots.chunks_exact(2).collect::<Vec<_>>();
    let paired = pair_bundles(&bundles, &payouts).unwrap();
    assert!(paired.contains(&vec![0, 1, 4, 5]));
    assert!(paired.contains(&vec![2, 3, 6, 7]));
    for p in &mut payouts[..2] {
        p.sats = AMOUNT + 3;
    }
    assert!(pair_bundles(&bundles, &payouts).is_none());
    Ok(())
}

#[test]
fn every_equal_group_reveals_its_full_denomination_together() -> Result<()> {
    for n in 4usize..=16 {
        let members = (0..n)
            .map(|i| Member {
                cosigner: pair().0,
                recipient: [i as u8; 32],
            })
            .collect::<Vec<_>>();
        let refund = Refund {
            key: pair().0,
            recovery: [99; 32],
        };
        for groups in 2..=n / 2 {
            let plan = Plan::new(
                Shape::EqualGroups(groups),
                members.clone(),
                vec![refund],
                EXPIRY,
                RootFee::Anchor,
            );
            if !n.is_multiple_of(groups) {
                ensure!(plan.is_err());
                continue;
            }
            let mut plan = plan?;
            let width = n / groups;
            let limits = |max_amounts, min_others| DisclosureLimits {
                max_amounts,
                min_others,
            };
            let budget = plan.budget();
            let ordinary = Plan::new(
                Shape::Groups(groups),
                members.clone(),
                vec![refund],
                EXPIRY,
                RootFee::Anchor,
            )?;
            let prices = ordinary.budget();
            assert_eq!(prices.guaranteed_other_payouts, 0);
            assert_eq!(prices.max_disclosed_amounts(), width);
            assert!(prices.meets_limits(limits(width, 0)));
            assert!(!prices.meets_limits(limits(width, 1)));
            assert_eq!(budget.max_disclosed_amounts(), n);
            assert!(!budget.meets_limits(limits(n - 1, width - 1)));
            assert!(!budget.meets_limits(limits(n, width)));
            assert!(budget.meets_limits(limits(n, width - 1)));
            assert_eq!(
                budget,
                Budget {
                    shape: Shape::EqualGroups(groups),
                    guaranteed_other_payouts: width - 1,
                    ..prices
                }
            );
            // Interleave values in script order. None of the original
            // adjacent groups would meet the requested minimum.
            let payouts = members
                .iter()
                .enumerate()
                .map(|(i, m)| Payout {
                    recipient: m.recipient,
                    sats: AMOUNT + (groups - i % groups) as u64,
                })
                .collect::<Vec<_>>();
            let total = payouts.iter().map(|p| p.sats).sum();
            let coin = Coin {
                point: OutPoint::null(),
                output: plan.funding(members[0], refund, total)?,
            };
            ensure!(ordinary.funding(members[0], refund, total)? == coin.output);
            let mut odd = payouts.clone();
            odd[0].sats += 100;
            odd[1].sats -= 100;
            ensure!(plan.closing_drafts(vec![coin.clone()], &odd).is_err());
            let mut swapped = payouts.clone();
            swapped.swap(0, 1);
            ensure!(plan.closing_drafts(vec![coin.clone()], &swapped).is_err());
            let drafts = plan.closing_drafts(vec![coin.clone()], &payouts)?;
            ensure!(plan.budget() == budget && drafts.len() == groups + 1);
            ensure!(drafts[0].group == (0..n).collect::<Vec<_>>());
            ensure!(drafts[0].inputs[0].0 == coin);
            for (i, d) in drafts.iter().skip(1).enumerate() {
                let slots = (i..n).step_by(groups).collect::<Vec<_>>();
                ensure!(d.group == slots && d.tx.output.len() == width);
                let keys = slots
                    .iter()
                    .map(|&s| members[s].cosigner)
                    .collect::<Vec<_>>();
                ensure!(d.inputs[0].1 == cooperative_script(&keys, None));
                let group = Coin::at(&drafts[0].tx, i)?;
                ensure!(d.inputs[0].0 == group);
                // The child need not be mined to know all these amounts.
                assert_eq!(group.sats() - d.fee, payouts[i].sats * width as u64);
                ensure!(d.offset((i + 1) % groups).is_err());
                for (j, &slot) in slots.iter().enumerate() {
                    ensure!(d.offset(slot)? == j);
                    ensure!(d.tx.output[j] == pay(payouts[slot].recipient, payouts[i].sats));
                }
            }
            let funding = Funding {
                locks: vec![Lock { height: 1, coin }],
                refund_blocks: EXPIRY,
                policy: Policy {
                    confirmations: 1,
                    claim_blocks: 3,
                },
            };
            let session = Session::prepare(plan, funding, payouts.clone())?;
            for invoice in payouts {
                assert_eq!(session.review(invoice, limits(n, width - 1))?, width - 1);
                assert!(session.review(invoice, limits(n - 1, width - 1)).is_err());
                assert!(session.review(invoice, limits(n, width)).is_err());
            }
        }
    }
    Ok(())
}

#[test]
fn private_funder_assignments_do_not_change_any_split_transaction() -> Result<()> {
    const N: usize = 5;
    // Include an uneven fee remainder. Deposits and payouts have their
    // own independent canonical order, including inside each subgroup.
    let members = (0..N)
        .map(|i| Member {
            cosigner: pair().0,
            recipient: [i as u8; 32],
        })
        .collect::<Vec<_>>();
    let mut refunds = (0..N)
        .map(|i| Refund {
            key: pair().0,
            recovery: [(i + N) as u8; 32],
        })
        .collect::<Vec<_>>();
    refunds.sort_unstable_by_key(|r| r.key.serialize());
    let payouts = members
        .iter()
        .map(|m| Payout {
            recipient: m.recipient,
            sats: AMOUNT,
        })
        .collect::<Vec<_>>();
    for shape in [Shape::Flat, Shape::Groups(2), Shape::Binary] {
        let build = |shift| -> Result<_> {
            let mut enrollment = members.clone();
            enrollment.rotate_left(shift);
            let mut requests = refunds.clone();
            requests.reverse();
            let plan = Plan::new(shape, enrollment.clone(), requests, EXPIRY, RootFee::Anchor)?;
            let mut locks = vec![];
            for (i, &refund) in refunds.iter().enumerate() {
                let member = enrollment[i];
                let wrong = Refund {
                    recovery: refunds[(i + 1) % N].recovery,
                    ..refund
                };
                assert!(plan.funding(member, wrong, AMOUNT).is_err());
                locks.push(Coin {
                    point: OutPoint {
                        vout: i as u32,
                        ..OutPoint::null()
                    },
                    output: plan.funding(member, refund, AMOUNT)?,
                });
            }
            let mut drafts = vec![];
            plan.root.drafts(locks.clone(), &payouts, &mut drafts)?;
            let txs = drafts.into_iter().map(|d| d.tx).collect::<Vec<_>>();
            Ok((locks, txs))
        };
        let expected = build(0)?;
        for shift in 1..N {
            assert_eq!(build(shift)?, expected);
        }
    }
    Ok(())
}

#[test]
fn contributors_cover_the_split_and_only_their_own_refund() -> Result<()> {
    for n in [2usize, 3, 8, 15, 16] {
        let keys = (0..n).map(|_| pair()).collect::<Vec<_>>();
        for count in [2, n] {
            let members = (0..n)
                .map(|i| Member {
                    cosigner: pair().0,
                    recipient: [i as u8; 32],
                })
                .collect::<Vec<_>>();
            let refunds = (0..count)
                .map(|i| Refund {
                    key: keys[i].0,
                    recovery: [(i + n) as u8; 32],
                })
                .collect::<Vec<_>>();
            let mut collision = refunds.clone();
            collision[1] = refunds[0];
            assert!(
                Plan::new(
                    Shape::Flat,
                    members.clone(),
                    collision,
                    EXPIRY,
                    RootFee::Fixed
                )
                .is_err()
            );
            for shape in [Shape::Flat, Shape::Binary] {
                let plan = Plan::new(
                    shape,
                    members.clone(),
                    refunds.clone(),
                    EXPIRY,
                    RootFee::Anchor,
                )?;
                let total = n as u64 * AMOUNT;
                let mut locks = vec![];
                for (i, (_, secret)) in keys.iter().take(count).enumerate() {
                    let principal =
                        total / count as u64 + u64::from((i as u64) < total % count as u64);
                    let coin = Coin {
                        point: OutPoint {
                            vout: i as u32,
                            ..OutPoint::null()
                        },
                        output: plan.funding(members[i], refunds[i], principal)?,
                    };
                    let tx = plan.refund(&coin, secret)?;
                    let recovery = refunds[i].recovery;
                    assert_eq!(tx.input[0].previous_output, coin.point);
                    assert_eq!(tx.input[0].sequence, Sequence::from_height(EXPIRY));
                    assert_eq!(tx.output[0].script_pubkey, pay(recovery, 0).script_pubkey);
                    assert!(tx.output[0].value.to_sat() + RATE * tx.vsize() as u64 <= coin.sats());
                    assert!(plan.refund(&coin, &keys[(i + 1) % count].1).is_err());
                    locks.push(coin);
                }
                let budget = plan.budget();
                assert_eq!(
                    locks.iter().map(Coin::sats).sum::<u64>(),
                    total + budget.all_fee_sats + budget.anchor_sats
                );
                let payouts = members
                    .iter()
                    .map(|m| Payout {
                        recipient: m.recipient,
                        sats: AMOUNT,
                    })
                    .collect::<Vec<_>>();
                let mut drafts = vec![];
                locks
                    .sort_unstable_by_key(|coin| refunds[coin.point.vout as usize].key.serialize());
                let mut swapped = locks.clone();
                swapped.swap(0, 1);
                assert!(plan.root.drafts(swapped, &payouts, &mut drafts).is_err());
                plan.root.drafts(locks, &payouts, &mut drafts)?;
                assert_eq!(drafts[0].tx.input.len(), count);
                assert_eq!(drafts[0].messages()?.len(), count);
                assert_eq!(
                    drafts
                        .iter()
                        .map(|d| d.group.len() * d.inputs.len())
                        .sum::<usize>(),
                    budget.signatures
                );
            }
        }
    }
    Ok(())
}

struct Holder {
    signing: Backup,
    recipient: Key,
    member: Member,
    invoice: Payout,
    seed: Backup,
    wallet: Wallet,
}

// Persist each randomized envelope with the participant who made it.
// An interrupted measurement reuses its funding and earlier envelopes.
// The two independent books still verify every transition on every run.
fn saved_envelope(
    owner: &Backup,
    step: &str,
    request: &[u8],
    create: impl FnOnce() -> Result<Envelope>,
) -> Result<Envelope> {
    let started = Instant::now();
    let mut created = false;
    let wire = owner.reopen()?.remember(step, request, || {
        created = true;
        create()?.encode()
    })?;
    let envelope = Envelope::decode(&wire)?;
    let action = if created { "saved" } else { "reopened" };
    println!("{action} {step} in {:.2?}", started.elapsed());
    Ok(envelope)
}

#[test]
fn completed_split_steps_reopen_only_for_the_same_request() -> Result<()> {
    let seed = Backup::new(Wallet::new().backup().as_slice())?;
    let wallet = Wallet::from_backup(&seed)?;
    let request = encode(&(wallet.owner(), 50_u64))?;
    let credit = saved_envelope(&seed, "credit", &request, || {
        Ok(Envelope::Deposit(wallet.deposit(50)?))
    })?;
    let retry = || anyhow::bail!("unexpected second generation");
    let restored = saved_envelope(&seed, "credit", &request, retry)?;
    assert_eq!(credit.encode()?, restored.encode()?);
    let changed = encode(&(wallet.owner(), 51_u64))?;
    assert!(saved_envelope(&seed, "credit", &changed, || unreachable!()).is_err());
    Ok(())
}

impl Session {
    // A fresh signer lacks the final root. If a trial restarts after
    // disclosure, the signer must remember the exact previously seen root
    // even when the new node only has the funding blocks.
    pub(super) fn before_broadcast(
        &self,
        node: &RegtestNode,
        source: OutPoint,
        invoice: Payout,
        key: &Backup,
    ) -> Result<()> {
        let expected = self.route(self.member(invoice)?)?;
        ensure!(expected.observed_root(node).is_err());
        let retained: Option<Transaction> = key.reopen()?.recall("root", &encode(&invoice)?)?;
        let recovered = recover(node, source, invoice, key);
        let delegated = Ticket::export(node, source, invoice, key);
        if let Some(root) = retained {
            ensure!(root == expected.steps[0].tx);
            ensure!(recovered?.pending == expected.exit(node)?.pending);
            ensure!(delegated?.1 == expected.ticket(node)?.1);
        } else {
            ensure!(
                recovered.is_err() && delegated.is_err(),
                "missing root was usable"
            );
        }
        Ok(())
    }
}

fn generate(store: &Store, shape: Shape, price: RootFee) -> Result<Branches> {
    let make = |name: &str| Key::issue(store, name, Purpose::Individual);
    let public = |key: &SecretKey| PublicKey::from_secret_key(&Secp256k1::new(), key);
    let payer = party(store, "reclaim")?;
    let mut holders = (0..PAYOUTS)
        .map(|n| -> Result<_> {
            let signing = store.record(&format!("cosigner-{n}"), || {
                Ok(Zeroizing::new(pair().1.secret_bytes().to_vec()))
            })?;
            let cosigner = public(&SecretKey::from_slice(&signing.reopen()?.recover()?)?);
            let seed = store.record(&format!("seed-{n}"), || {
                Ok(Zeroizing::new(Wallet::new().backup().to_vec()))
            })?;
            let key = make(&format!("recipient-{n}"))?;
            let recipient = key.address();
            Ok(Holder {
                signing,
                member: Member {
                    cosigner,
                    recipient,
                },
                recipient: key,
                wallet: Wallet::from_backup(&seed)?,
                seed,
                invoice: Payout {
                    sats: AMOUNT,
                    recipient,
                },
            })
        })
        .collect::<Result<Vec<_>>>()?;
    holders.sort_unstable_by_key(|h| h.member.recipient);
    let recovery = make("recovery")?.address();
    let funding = Refund {
        key: public(&payer),
        recovery,
    };
    let build = || {
        Plan::new(
            shape,
            holders.iter().map(|h| h.member).collect(),
            vec![funding],
            EXPIRY,
            price,
        )
    };
    let plan = build()?;
    let prices = plan.budget();
    let limits = DisclosureLimits {
        max_amounts: prices.max_disclosed_amounts(),
        min_others: 0,
    };
    let principal = PAYOUTS as u64 * AMOUNT;
    let source = make("source")?;
    let address = Address::p2wsh(&source.script, Network::Regtest);
    let node = RegtestNode::matured(Engine::Stock, store, &[address])?;
    let subsidy = Coin::at(&node.block(1)?.txdata[0], 0)?;
    let mut outputs = vec![
        plan.funding(holders.last().unwrap().member, funding, principal)?,
        pay(make("funding-change")?.address(), 0),
    ];
    outputs[1].value = Amount::from_sat(subsidy.sats() - outputs[0].value.to_sat() - fee(&outputs));
    let funded = source.sign(&subsidy, outputs.clone())?;
    let at = node.height()? + 1;
    let lock = Lock {
        height: at,
        coin: Coin::at(&funded, 0)?,
    };
    let root = lock.coin.point;
    let refund = plan.refund(&lock.coin, &payer)?;
    assert!(plan.refund(&lock.coin, &pair().1).is_err());
    plan.retain_refund(&store.existing("reclaim")?, &lock.coin, &refund)?;
    node.broadcast_and_mine(&funded, at, verify_payment(&subsidy, &funded, &outputs)?)?;
    let funding = node.blocks(at)?;
    rejected_early(&node, &refund)?;
    let policy = Policy {
        confirmations: 1,
        claim_blocks: 3,
    };
    let (issuer, recipients) = holders.split_last().unwrap();
    let request = encode(&(shape, price, &lock.coin, principal))?;
    let Envelope::Deposit(credit) = saved_envelope(&issuer.seed, "credit", &request, || {
        Ok(Envelope::Deposit(issuer.wallet.deposit(principal)?))
    })?
    else {
        anyhow::bail!("expected the opening credit")
    };
    let mut sender = plan.open(&node, policy, vec![(lock.clone(), credit.clone())])?;
    let mut reader = build()?.open(&node, policy, vec![(lock.clone(), credit)])?;
    let mut bytes = 0;
    for (i, other) in recipients.iter().enumerate() {
        let ledger = sender.ledger();
        let request = encode(&(
            ledger.pool(),
            ledger.tree().root(),
            other.wallet.owner(),
            other.invoice,
        ))?;
        let step = format!("transfer-{}", i + 1);
        let payment = saved_envelope(&issuer.seed, &step, &request, || {
            issuer
                .wallet
                .pay(ledger, &[(other.wallet.delivery(None), AMOUNT)])
        })?;
        let send = PaymentWindow::new(vec![payment])?;
        let wire = send.encode()?;
        bytes += wire.len();
        sender.apply(&node, &send)?;
        reader.apply(&node, &PaymentWindow::decode(&wire)?)?;
        assert_eq!(reader.ledger().pool(), sender.ledger().pool());
        assert_eq!(other.wallet.scan(reader.ledger())?.balance()?, AMOUNT);
    }
    let claims = holders
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let ledger = sender.ledger();
            let request = encode(&(ledger.pool(), ledger.tree().root(), h.invoice))?;
            println!("withdrawal {} of {}", i + 1, holders.len());
            saved_envelope(&h.seed, "withdrawal", &request, || {
                h.wallet
                    .prove_single_withdrawal(SingleVerifier::Sha256V2, ledger, h.invoice, 0)
            })
        })
        .collect::<Result<Vec<_>>>()?;
    for env in &claims {
        bytes += env.encode()?.len();
    }
    println!("verified private envelopes {bytes} bytes");
    let mut first = sender.close(&node, &claims)?;
    let mut second = reader.close(&node, &claims)?;
    let first_owner = &holders[0];
    let other = holders.last().unwrap();
    assert!(
        first
            .approve(&node, other.invoice, limits, &first_owner.signing)
            .is_err()
    );
    let wrong = Payout {
        sats: AMOUNT + 1,
        ..first_owner.invoice
    };
    assert!(
        first
            .approve(&node, wrong, limits, &first_owner.signing)
            .is_err()
    );
    let matches = first.review(first_owner.invoice, limits)?;
    let prior = first_owner.signing.reopen()?.signing_state()?;
    let strict = DisclosureLimits {
        max_amounts: limits.max_amounts - 1,
        ..limits
    };
    let refused = first
        .approve(&node, first_owner.invoice, strict, &first_owner.signing)
        .err()
        .context("signed above amount cap")?;
    ensure!(refused.to_string().contains("too many payout amounts"));
    assert!(
        first
            .approve(
                &node,
                first_owner.invoice,
                DisclosureLimits {
                    min_others: matches + 1,
                    ..limits
                },
                &first_owner.signing
            )
            .is_err()
    );
    ensure!(first_owner.signing.reopen()?.signing_state()? == prior);
    assert!(
        first
            .retain(&node, first_owner.invoice, &first_owner.signing)
            .is_err()
    );
    // Each recipient can withhold its root share until its own downstream
    // transactions are signed. Independent readers check the same shares.
    let mut count = 0;
    while !first.drafts[0].complete() {
        let before = count;
        for (i, h) in holders.iter().enumerate() {
            let signer = if i % 2 == 0 { &first } else { &second };
            if let Some(share) = signer.approve(&node, h.invoice, limits, &h.signing)? {
                let same = signer
                    .approve(&node, h.invoice, limits, &h.signing)?
                    .unwrap();
                assert_eq!(encode(&share)?, encode(&same)?);
                let mut bad = share.clone();
                bad.signatures[0][1] ^= 1;
                assert!(first.receive(&bad).is_err());
                if share.branch != 0 {
                    let mut early = share.clone();
                    early.branch = 0;
                    assert!(second.receive(&early).is_err());
                }
                first.receive(&share)?;
                second.receive(&decode(&encode(&share)?)?)?;
                assert!(first.receive(&share).is_err());
                count += 1;
            }
        }
        ensure!(count > before, "no signing progress");
    }
    assert_eq!(
        count,
        first.drafts.iter().map(|d| d.group.len()).sum::<usize>()
    );
    for h in recipients {
        second.retain(&node, h.invoice, &h.signing)?;
    }
    // Neither participant can learn the root from the node yet. Only
    // the first has a direct handoff. A resumed trial keeps prior knowledge.
    first.before_broadcast(&node, root, other.invoice, &other.signing)?;
    first.before_broadcast(&node, root, first_owner.invoice, &first_owner.signing)?;
    assert!(recover(&node, root, wrong, &first_owner.signing).is_err());
    drop((first, second));
    let retrieve = |n: &RegtestNode, h: &Holder| recover(n, root, h.invoice, &h.signing);
    let exit = retrieve(&node, first_owner)?;
    let (ticket, package) = Ticket::export(&node, root, first_owner.invoice, &first_owner.signing)?;
    let watch = |node: &RegtestNode| ticket.inspect(node, &package);
    let mut corrupt = package.clone();
    corrupt[0] ^= 1;
    ensure!(ticket.inspect(&node, &corrupt).is_err());
    ensure!(watch(&node)?.pending == exit.pending);
    println!(
        "delegated exit {} bytes for {} transactions",
        package.len(),
        exit.pending.len()
    );
    let path_len = exit.pending.len();
    assert_eq!(path_len, prices.first[0].transactions);
    assert_eq!(
        exit.pending.iter().map(|(_, fee)| *fee).sum::<u64>(),
        prices.first[0].fee_sats
    );
    let (head, cost) = &exit.pending[0];
    node.broadcast_and_mine(head, at + 1, *cost)?;
    ensure!(watch(&node)?.pending == exit.pending[1..]);
    ensure!(node.policy_rejection(&refund)?.is_some());
    let after = retrieve(&node, other)?;
    assert_eq!(
        after.pending.len(),
        prices.first[PAYOUTS - 1].transactions - 1
    );
    for (tx, f) in watch(&node)?.pending {
        node.broadcast_and_mine(&tx, node.height()? + 1, f)?;
    }
    ensure!(node.unspent(&exit.payout)?);
    assert!(retrieve(&node, first_owner)?.pending.is_empty());
    ensure!(watch(&node)?.pending.is_empty());
    node.check_rollback(at + 1, |short| {
        ensure!(short.unspent(&lock.coin)?);
        ensure!(!short.unspent(&exit.payout)?);
        let recovery = watch(short)?;
        ensure!(recovery.unconfirmed() == path_len);
        ensure!(recovery.pending == exit.pending[recovery.in_mempool..]);
        ensure!(retrieve(short, first_owner)?.pending == recovery.pending);
        println!(
            "after rollback {} of {} transactions already in mempool",
            recovery.in_mempool, path_len
        );
        Ok(())
    })?;
    let restarted = RegtestNode::import(Engine::Stock, &funding)?;
    ensure!(retrieve(&restarted, first_owner)?.pending == exit.pending);
    ensure!(watch(&restarted)?.pending == exit.pending);
    // The final cosigner received no completed transaction from the
    // coordinator. Seeing it in a block must leave a durable signed root.
    let learned = retrieve(&restarted, other)?;
    ensure!(learned.pending[0] == exit.pending[0]);
    restarted.stop()?;
    // A different recipient returns after the original root expiry.
    if shape != Shape::Flat {
        node.mine_empty(u32::from(EXPIRY))?;
    }
    for h in holders.iter().rev() {
        let branch = retrieve(&node, h)?;
        for (tx, f) in branch.pending {
            node.broadcast_and_mine(&tx, node.height()? + 1, f)?;
        }
        ensure!(node.unspent(&branch.payout)?);
    }
    let spent = holders.remove(0).recipient;
    let mut outs = vec![pay(make("swept")?.address(), 0)];
    outs[0].value = Amount::from_sat(exit.payout.sats() - fee(&outs));
    let sweep = spent.sign(&exit.payout, outs.clone())?;
    node.broadcast_and_mine(
        &sweep,
        node.height()? + 1,
        verify_payment(&exit.payout, &sweep, &outs)?,
    )?;
    let collected = node.blocks(node.height()?)?.split_off(at as usize);
    node.stop()?;
    let timeout = RegtestNode::import(Engine::Stock, &funding)?;
    timeout.mine_empty(u32::from(EXPIRY) - 2)?;
    ensure!(watch(&timeout)?.pending == exit.pending);
    rejected_early(&timeout, &refund)?;
    ensure!(retrieve(&timeout, &holders[0])?.pending == exit.pending);
    timeout.mine_empty(1)?;
    ensure!(watch(&timeout).is_err());
    ensure!(retrieve(&timeout, &holders[0]).is_err());
    let charge = lock.coin.sats() - refund.output[0].value.to_sat();
    timeout.broadcast_and_mine(&refund, at + u32::from(EXPIRY), charge)?;
    ensure!(watch(&timeout).is_err());
    ensure!(retrieve(&timeout, &holders[0]).is_err());
    let expired = timeout.blocks(timeout.height()?)?.split_off(at as usize);
    timeout.stop()?;
    Ok(Branches {
        funding,
        collected,
        expired,
    })
}

// Measure the actual confirmed graph and both branches without a
// private ledger. These blocks establish no off-chain payment count.
fn replay(round: &Branches, shape: Shape, price: RootFee) -> Result<()> {
    let at = u32::try_from(round.funding.len())?;
    let node = RegtestNode::import(Engine::Stock, &round.funding)?;
    let issued = node.block(at)?;
    let tx = only_payment(&issued)?;
    let opening = Coin::at(&node.block(1)?.txdata[0], 0)?;
    let funding_fee = verify_payment(&opening, tx, &tx.output)?;
    let source = Coin::at(tx, 0)?;
    let mut live = HashMap::from([(source.point, source.clone())]);
    let chain = Chain::decode(&round.collected)?;
    let (last, splits) = chain.split_last().context("missing sweep")?;
    let sweep = only_payment(last)?;
    let swept = sweep.input[0].previous_output;
    let mut total = 0;
    let mut size = 0;
    let mut first = None;
    let mut signatures = 0;
    let mut count = 0;
    let mut root_script = None;
    for (block, raw) in splits.iter().zip(&round.collected) {
        if block.txdata.len() > 1 {
            let split = only_payment(block)?;
            ensure!(split.input.len() == 1);
            let input = &split.input[0];
            let from = live
                .remove(&input.previous_output)
                .context("unknown split")?;
            let paid = split.output.iter().try_fold(from.sats(), |budget, o| {
                budget
                    .checked_sub(o.value.to_sat())
                    .context("unfunded split")
            })?;
            let root = count == 0;
            ensure!(input.witness.len() >= 3 + usize::from(root));
            let sigs = input.witness.len() - 1 - usize::from(root);
            let script =
                bitcoin::Script::from_bytes(input.witness.last().context("missing script")?);
            ensure!(from.output.script_pubkey == script.to_p2wsh());
            if root {
                ensure!(sigs == PAYOUTS);
                root_script = Some(script.as_bytes());
            }
            let mut template = split.clone();
            template.input[0].witness = witness(script, root, &vec![vec![0; 73]; sigs]);
            ensure!(paid == RATE * template.vsize() as u64);
            node.check_spend(split, paid)?;
            size += split.vsize();
            total += paid;
            signatures += sigs;
            count += 1;
            let mut leaves = split.output.len();
            if root && let Some(anchor) = price.output() {
                ensure!(split.output.last() == Some(&anchor), "wrong root anchor");
                leaves -= 1;
                ensure!(node.height()? == at);
            }
            let width = match shape {
                Shape::Flat => PAYOUTS,
                Shape::Binary => 2,
                Shape::Groups(groups) | Shape::EqualGroups(groups) | Shape::TwoAmounts(groups)
                    if root =>
                {
                    groups
                }
                Shape::Groups(_) | Shape::EqualGroups(_) | Shape::TwoAmounts(_) => sigs,
            };
            ensure!(leaves == width);
            for i in 0..leaves {
                let coin = Coin::at(split, i)?;
                ensure!(live.insert(coin.point, coin).is_none());
            }
            if split.compute_txid() == swept.txid {
                first = Some((
                    count,
                    size,
                    total,
                    live.keys().copied().collect::<HashSet<_>>(),
                ));
            }
        }
        node.submit_block(raw)?;
    }
    let (first_count, first_size, first_cost, visible) =
        first.context("no independently spendable payment")?;
    let exposed = live.keys().filter(|id| visible.contains(*id)).count();
    let (path, selected, all) = match shape {
        Shape::Flat => (1, PAYOUTS, 1),
        Shape::Binary => (3, 2, PAYOUTS - 1),
        Shape::Groups(k) | Shape::EqualGroups(k) | Shape::TwoAmounts(k) => (2, PAYOUTS / k, 1 + k),
    };
    ensure!(first_count == path && exposed == selected && count == all);
    ensure!(live.len() == PAYOUTS && live.values().all(|c| c.sats() == AMOUNT));
    ensure!(
        live.values().map(Coin::sats).sum::<u64>() + total + price.anchor_sats() == source.sats()
    );
    let swept = live.remove(&swept).context("sweep not from a leaf")?;
    let sweep_fee = verify_payment(&swept, sweep, &sweep.output)?;
    node.submit_block(round.collected.last().unwrap())?;
    for c in live.values() {
        ensure!(node.unspent(c)?);
    }
    ensure!(node.unspent(&Coin::at(sweep, 0)?)?);
    if price == RootFee::Anchor {
        let root = only_payment(&splits[0])?;
        let anchor = Coin::at(root, root.output.len() - 1)?;
        ensure!(node.unspent(&anchor)?);
    }
    node.stop()?;
    let timeout = RegtestNode::import(Engine::Stock, &round.funding)?;
    let expired = Chain::decode(&round.expired)?;
    ensure!(expired.len() == usize::from(EXPIRY));
    let refund = only_payment(expired.last().context("missing refund")?)?;
    ensure!(refund.input.len() == 1 && refund.output.len() == 1);
    ensure!(
        refund.input[0].previous_output == source.point
            && refund.input[0].sequence == Sequence::from_height(EXPIRY)
            && refund.input[0].witness.last() == root_script
    );
    let refund_fee = source
        .sats()
        .checked_sub(refund.output[0].value.to_sat())
        .context("unfunded refund")?;
    let (last, waiting) = round.expired.split_last().unwrap();
    for raw in waiting {
        timeout.submit_block(raw)?;
    }
    timeout.check_spend(refund, refund_fee)?;
    timeout.submit_block(last)?;
    ensure!(timeout.unspent(&Coin::at(refund, 0)?)?);
    timeout.stop()?;
    if price == RootFee::Anchor {
        let payments = splits
            .iter()
            .filter(|b| b.txdata.len() > 1)
            .take(first_count)
            .map(only_payment)
            .collect::<Result<Vec<_>>>()?;
        sponsored_path(round, tx, funding_fee, &payments, sweep, sweep_fee)?;
    }
    println!(
        "{}",
        serde_json::json!({
            "shape":format!("{shape:?}"),"payouts":PAYOUTS, "locked_sats":source.sats(), "anchor_sats":price.anchor_sats(),
            "funding_vbytes":tx.vsize(),"funding_sats":funding_fee,
            "first_splits":first_count,"first_vbytes":first_size,"first_sats":first_cost,"exposed":exposed,
            "all_splits":count,"signatures":signatures,"all_vbytes":size,"all_sats":total,
            "one_sweep_vbytes":sweep.vsize(),"one_sweep_sats":sweep_fee,
            "refund_vbytes":refund.vsize(),"refund_sats":refund_fee,
        })
    );
    Ok(())
}

// A second, independently mined fee coin joins only the child. Replay
// the exact same funding transaction, all signed ancestors for one payee
// and its signed sweep without the agreement participants or their keys.
fn sponsored_path(
    round: &Branches,
    funding: &Transaction,
    funding_fee: u64,
    path: &[&Transaction],
    sweep: &Transaction,
    sweep_fee: u64,
) -> Result<()> {
    use crate::trial::{FeeBudget, FeeStatus, FeeTicket, Sponsor};
    let (_, prefix) = round.funding.split_last().context("missing funding")?;
    let node = RegtestNode::import(Engine::Stock, prefix)?;
    let booster = Sponsor::generate();
    node.mine(1, &booster.address())?;
    let source = Coin::at(&node.block(node.height()?)?.txdata[0], 0)?;
    node.mine_empty(bitcoin::blockdata::constants::COINBASE_MATURITY)?;
    node.broadcast_and_mine(funding, node.height()? + 1, funding_fee)?;
    let (root, rest) = path.split_first().context("empty path")?;
    let paid = |source: &Coin, tx: &Transaction| -> Result<u64> {
        ensure!(tx.input.len() == 1 && tx.input[0].previous_output == source.point);
        tx.output.iter().try_fold(source.sats(), |v, o| {
            v.checked_sub(o.value.to_sat()).context("negative fee")
        })
    };
    let root_fee = paid(&Coin::at(funding, 0)?, root)?;
    let anchor = Coin::at(root, root.output.len() - 1)?;
    let rate = 5;
    let reserve =
        crate::trial::FeeReserve::for_root(root, root_fee, rate)?.context("missing fee anchor")?;
    let change = Sponsor::generate();
    let budget = FeeBudget {
        source: &source,
        change: change.destination(),
        max_sats: reserve.sponsor_sats,
    };
    let (child, fee) = booster.boost_root(&budget, root, root_fee, rate)?;
    let cost = source.sats() - child.output[0].value.to_sat();
    ensure!(fee == cost + anchor.sats());
    ensure!(cost == reserve.sponsor_sats && fee == reserve.child_fee_sats);
    ensure!(child.vsize() <= reserve.child_vbytes && source.sats() >= reserve.min_input_sats);
    ensure!(rate * (root.vsize() + child.vsize()) as u64 <= fee + root_fee);
    let policy = Policy {
        confirmations: 1,
        claim_blocks: 1,
    };
    let (ticket, bytes) = FeeTicket::issue(
        &node,
        vec![Coin::at(funding, 0)?],
        Some((policy, EXPIRY)),
        (root, root_fee),
        (&child, fee),
        &budget,
    )?;
    ensure!(ticket.relay(&node, &bytes)? == FeeStatus::Pending);
    node.mine_empty(1)?;
    ensure!(ticket.inspect(&node, &bytes)? == FeeStatus::Paid);
    ensure!(!node.unspent(&source)? && !node.unspent(&anchor)?);
    ensure!(node.unspent(&Coin::at(&child, 0)?)?);
    let mut previous = *root;
    for tx in rest {
        let index = tx.input[0].previous_output.vout as usize;
        let coin = Coin::at(previous, index)?;
        node.broadcast_and_mine(tx, node.height()? + 1, paid(&coin, tx)?)?;
        previous = tx;
    }
    let payout = Coin::at(previous, sweep.input[0].previous_output.vout as usize)?;
    ensure!(node.unspent(&payout)? && paid(&payout, sweep)? == sweep_fee);
    node.broadcast_and_mine(sweep, node.height()? + 1, sweep_fee)?;
    ensure!(node.unspent(&Coin::at(sweep, 0)?)? && !node.unspent(&payout)?);
    node.stop()?;
    println!(
        "{}",
        serde_json::json!({
            "package_sat_vb":rate, "root_vbytes":root.vsize(), "root_sats":root_fee,
            "child_vbytes":child.vsize(), "child_sats":fee, "anchor_sats":anchor.sats(),
            "additional_sponsor_sats":cost, "fee_handoff_bytes":bytes.len(), "unchanged_sweep":sweep.compute_txid()
        })
    );
    Ok(())
}

struct Trial {
    shape: Shape,
    price: RootFee,
    file: &'static str,
}

impl Trial {
    fn record(&self) -> Result<()> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(self.file);
        ensure!(!path.try_exists()?);
        Store::run("fanout", &path, |store| {
            let recording = generate(store, self.shape, self.price)?;
            replay(&recording, self.shape, self.price)?;
            round::save(&path, &recording)
        })
    }

    fn replay(&self) -> Result<()> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(self.file);
        replay(&round::read(&path)?, self.shape, self.price)
    }
}

const FLAT: Trial = Trial {
    shape: Shape::Flat,
    price: RootFee::Fixed,
    file: "split-flat.json",
};

#[test]
#[ignore = "stock regtest, creates private proofs and disposable funding"]
fn sign_flat_exits() -> Result<()> {
    FLAT.record()
}

#[test]
#[ignore = "verify the public payout graph with stock regtest"]
fn replay_flat_exits() -> Result<()> {
    FLAT.replay()
}

const TREE: Trial = Trial {
    shape: Shape::Binary,
    price: RootFee::Fixed,
    file: "split-binary.json",
};

#[test]
#[ignore = "stock regtest, creates private proofs and disposable funding"]
fn sign_tree_exits() -> Result<()> {
    TREE.record()
}

#[test]
#[ignore = "verify the public payout graph with stock regtest"]
fn replay_tree_exits() -> Result<()> {
    TREE.replay()
}

const GROUPED: Trial = Trial {
    shape: Shape::Groups(3),
    price: RootFee::Fixed,
    file: "split-groups.json",
};

#[test]
#[ignore = "stock regtest, creates private proofs and disposable funding"]
fn sign_grouped_exits() -> Result<()> {
    GROUPED.record()
}

#[test]
#[ignore = "verify the public payout graph with stock regtest"]
fn replay_grouped_exits() -> Result<()> {
    GROUPED.replay()
}

const ANCHORED: Trial = Trial {
    shape: Shape::Groups(3),
    price: RootFee::Anchor,
    file: "split-anchored.json",
};

#[test]
#[ignore = "stock regtest, creates private proofs and disposable funding"]
fn sign_anchored_exits() -> Result<()> {
    ANCHORED.record()
}

#[test]
#[ignore = "verify anchored exit and raise its first fee on a new stock branch"]
fn replay_anchored_exits() -> Result<()> {
    ANCHORED.replay()
}
