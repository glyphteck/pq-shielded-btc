//! The same funding coin on two isolated histories. The claim and refund
//! are mutually exclusive. The public recording omits the private updates.
use super::*;
use crate::pqsb::{Key, Purpose, destination, fee, verify_payment};
use bitcoin::{Address, Network, secp256k1::rand::thread_rng};
use glyphteck_delivery::recovery::{Backup, Store};
use glyphteck_regtest::{Engine, round};
use std::path::Path;
use zeroize::Zeroizing;

pub(super) fn pair() -> (PublicKey, SecretKey) {
    let secp = Secp256k1::new();
    let secret = SecretKey::new(&mut thread_rng());
    (PublicKey::from_secret_key(&secp, &secret), secret)
}

pub(super) fn party(store: &Store, name: &str) -> Result<SecretKey> {
    let saved = store.record(name, || {
        Ok(Zeroizing::new(pair().1.secret_bytes().to_vec()))
    })?;
    Ok(SecretKey::from_slice(&saved.reopen()?.recover()?)?)
}

#[test]
fn separate_signers_lifetime_and_capacity() -> Result<()> {
    let mut c = Contract {
        payer: pair().0,
        payee: pair().0,
        change: [1; 32],
        payout: [2; 32],
        refund_blocks: 8,
        release: Release::Mutual,
    };
    assert!(c.funding(1).is_err());
    assert!(c.funding(u64::MAX).is_err());
    assert!(c.funding(100_000)?.script_pubkey.is_p2wsh());
    assert!(c.fee(true)? < c.fee(false)?);
    assert!(
        Contract {
            refund_blocks: 0,
            ..c
        }
        .funding(100_000)
        .is_err()
    );
    assert!(
        Contract {
            payout: c.change,
            ..c
        }
        .funding(100_000)
        .is_err()
    );
    let source = Coin {
        point: bitcoin::OutPoint::null(),
        output: pay([4; 32], 1_000_000),
    };
    assert!(funding(&source, &[], [5; 32]).is_err());
    assert!(funding(&source, &[(c, 100_000); 2], [5; 32]).is_err());
    assert!(funding(&source, &[(c, 100_000)], c.payout).is_err());
    assert!(funding(&source, &[(c, 100_000)], [4; 32]).is_err());
    let d = Contract {
        payer: pair().0,
        payee: pair().0,
        payout: [6; 32],
        change: [7; 32],
        ..c
    };
    assert_eq!(
        funding(&source, &[(c, 100_000), (d, 200_000)], [5; 32])?.len(),
        3
    );
    c.payee = c.payer;
    assert!(c.funding(100_000).is_err());
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Branches {
    pub(super) funding: Vec<String>,
    // Both extensions start at the first block after funding.
    pub(super) collected: Vec<String>,
    pub(super) expired: Vec<String>,
}

pub(super) fn rejected_early(node: &RegtestNode, refund: &Transaction) -> Result<()> {
    let reason = node
        .policy_rejection(refund)?
        .context("early refund accepted")?;
    ensure!(
        reason.contains("non-BIP68-final"),
        "unexpected rejection {reason}"
    );
    Ok(())
}

pub(super) fn only_payment(block: &bitcoin::Block) -> Result<&Transaction> {
    ensure!(block.txdata.len() == 2);
    Ok(&block.txdata[1])
}

fn read_contract(close: &Transaction, refund_blocks: u16) -> Result<Contract> {
    ensure!(close.input.len() == 1 && close.output.len() == 3 && close.input[0].witness.len() == 4);
    let script = bitcoin::Script::from_bytes(&close.input[0].witness[3]);
    let key = |index: usize| -> Result<PublicKey> {
        let Some(bitcoin::script::Instruction::PushBytes(bytes)) =
            script.instructions_minimal().nth(index).transpose()?
        else {
            anyhow::bail!("missing channel key")
        };
        Ok(PublicKey::from_slice(bytes.as_bytes())?)
    };
    let terms = Contract {
        payer: key(1)?,
        payee: key(3)?,
        change: destination(&close.output[1])?,
        payout: destination(&close.output[0])?,
        refund_blocks,
        release: Release::Mutual,
    };
    ensure!(script == terms.script()?.as_script());
    ensure!(glyphteck_regtest::read_data(close)?.len() == 32);
    Ok(terms)
}

impl Branches {
    /// All claims settle independently. On the second history the last
    /// payee never closes. Earlier claims must still be spendable. Public
    /// blocks cannot establish the number or content of private updates.
    fn replay(&self) -> Result<()> {
        let prefix = u32::try_from(self.funding.len())?;
        let node = RegtestNode::import(Engine::Stock, &self.funding)?;
        let opening = Coin::at(&node.block(1)?.txdata[0], 0)?;
        let funded = node.block(prefix)?;
        let parent = only_payment(&funded)?;
        let (change, locks) = parent.output.split_last().context("missing change")?;
        let n = locks.len();
        let delay = u16::try_from(self.expired.len())?;
        ensure!(n > 0 && n < self.expired.len() && self.collected.len() == n + 1);
        ensure!(self.expired[..n - 1] == self.collected[..n - 1]);
        let branch = crate::chain::Chain::decode(&self.collected)?;
        let claims = branch[..n]
            .iter()
            .map(only_payment)
            .collect::<Result<Vec<_>>>()?;
        let sweep = only_payment(&branch[n])?;
        let refund_chain = crate::chain::Chain::decode(&self.expired)?;
        let refund = only_payment(refund_chain.last().context("missing refund")?)?;
        ensure!(
            refund.input.len() == 1
                && refund.input[0].witness.len() == 3
                && refund.output.len() == 1
        );
        ensure!(
            refund_chain[n - 1..self.expired.len() - 1]
                .iter()
                .all(|b| b.txdata.len() == 1)
        );
        let lock = Coin::at(parent, n - 1)?;
        let last_terms = read_contract(claims[n - 1], delay)?;
        // Keep a recipient's signed path alongside the payer's refund.
        // Neither observer can choose a confirmation height.
        let terminal = claims[n - 1];
        let (holder, path) = exit::Route {
            sources: vec![lock.clone()],
            refund_blocks: delay,
            policy: Policy {
                confirmations: 1,
                claim_blocks: 3,
            },
            steps: vec![exit::Step {
                tx: terminal.clone(),
                fee: last_terms.fee(false)?,
            }],
            payout: Coin::at(terminal, 0)?,
        }
        .ticket(&node)?;
        ensure!(holder.inspect(&node, &path)?.blocks_before_refund == Some(u32::from(delay) - 1));
        let wallet = Backup::new(b"public refund replay")?;
        let (ticket, bytes) = last_terms.retain_refund(&wallet, &lock, refund)?;
        ensure!(RefundTicket::restore(&wallet, &lock)? == (ticket, bytes.clone()));
        drop(wallet);
        let mut corrupt = bytes.clone();
        corrupt[0] ^= 1;
        ensure!(ticket.relay(&node, &corrupt).is_err());
        let mut contracts = vec![];
        let mut paid = 0;
        let mut locked = 0;
        let mut size = 0;
        let mut cost = 0;
        for (i, close) in claims.iter().enumerate() {
            let terms = read_contract(close, delay)?;
            let coin = Coin::at(parent, i)?;
            let charge = terms.fee(false)?;
            let principal = coin.sats().checked_sub(charge).context("unfunded lock")?;
            ensure!(coin.output == terms.funding(principal)? && node.unspent(&coin)?);
            ensure!(close.input[0].previous_output == coin.point);
            node.check_spend(close, charge)?;
            if i + 1 == n {
                node.admit(close, charge)?;
                ensure!(
                    ticket.relay(&node, &bytes)? == RefundStatus::Competing(close.compute_txid())
                );
            }
            node.submit_block(&self.collected[i])?;
            ensure!(!node.unspent(&coin)? && node.unspent(&Coin::at(close, 0)?)?);
            size += close.vsize();
            cost += charge;
            paid += close.output[0].value.to_sat();
            locked += coin.sats();
            contracts.push((terms, principal));
        }
        let expected = funding(&opening, &contracts, destination(change)?)?;
        let miner = verify_payment(&opening, parent, &expected)?;
        let sweep_fee = verify_payment(&Coin::at(claims[0], 0)?, sweep, &sweep.output)?;
        node.check_spend(sweep, sweep_fee)?;
        node.submit_block(&self.collected[n])?;
        ensure!(node.unspent(&Coin::at(sweep, 0)?)?);
        ensure!(node.policy_rejection(refund)?.is_some());
        ensure!(
            ticket.relay(&node, &bytes)? == RefundStatus::OtherConfirmed(terminal.compute_txid())
        );
        let closed = holder.relay(&node, &path)?;
        ensure!(closed.unconfirmed() == 0);
        // The recording collects the first payout. Only the single channel
        // case collects the last one watched by this ticket.
        let by = sweep.compute_txid();
        let first = Coin::at(claims[0], 0)?;
        let spent = Some(OutputState::Spent(by));
        ensure!(OutputState::read(&node, &first)? == spent);
        let last = if n == 1 {
            spent
        } else {
            Some(OutputState::Available { confirmations: 2 })
        };
        ensure!(closed.confirmed == last);
        node.check_rollback(node.height()?, |short| {
            let pending = Some(OutputState::PendingSpend {
                confirmations: u32::try_from(n)?,
                by,
            });
            ensure!(OutputState::read(short, &first)? == pending);
            let restored = holder.inspect(short, &path)?;
            let last = if n == 1 {
                pending
            } else {
                Some(OutputState::Available { confirmations: 1 })
            };
            ensure!(restored.unconfirmed() == 0 && restored.confirmed == last);
            Ok(())
        })?;
        ensure!(holder.inspect(&node, &path)?.confirmed == closed.confirmed);
        node.stop()?;

        let terms = contracts[n - 1].0;
        ensure!(refund.input[0].previous_output == lock.point);
        ensure!(refund.input[0].witness[2] == *terms.script()?.as_bytes());
        ensure!(refund.input[0].sequence == Sequence::from_height(delay));
        let refund_fee = terms.fee(true)?;
        ensure!(
            refund.output[0]
                == pay(
                    terms.change,
                    lock.sats().checked_sub(refund_fee).context("refund fee")?
                )
        );
        let timeout = RegtestNode::import(Engine::Stock, &self.funding)?;
        let (last, waiting) = self.expired.split_last().context("no timeout")?;
        for (i, raw) in waiting.iter().enumerate() {
            ensure!(
                ticket.relay(&timeout, &bytes)?
                    == RefundStatus::Waiting((waiting.len() - i) as u32)
            );
            rejected_early(&timeout, refund)?;
            timeout.submit_block(raw)?;
        }
        timeout.check_spend(refund, refund_fee)?;
        ensure!(ticket.inspect(&timeout, &bytes)? == RefundStatus::Ready);
        for _ in 0..2 {
            ensure!(ticket.relay(&timeout, &bytes)? == RefundStatus::InMempool);
        }
        timeout.submit_block(last)?;
        ensure!(
            ticket.relay(&timeout, &bytes)?
                == RefundStatus::Returned(OutputState::Available { confirmations: 1 })
        );
        timeout.check_rollback(timeout.height()?, |short| {
            ensure!(ticket.relay(short, &bytes)? == RefundStatus::InMempool);
            Ok(())
        })?;
        ensure!(
            ticket.inspect(&timeout, &bytes)?
                == RefundStatus::Returned(OutputState::Available { confirmations: 1 })
        );
        ensure!(timeout.policy_rejection(claims[n - 1])?.is_some());
        ensure!(timeout.unspent(&Coin::at(refund, 0)?)?);
        for claim in &claims[..n - 1] {
            ensure!(timeout.unspent(&Coin::at(claim, 0)?)?);
        }
        timeout.stop()?;

        // The same funding transaction confirms two heights later. Its
        // original refund remains valid, but the original deadline does not.
        let shifted = RegtestNode::import(Engine::Stock, &self.funding[..prefix as usize - 1])?;
        ensure!(ticket.inspect(&shifted, &bytes)? == RefundStatus::Unavailable);
        ensure!(holder.inspect(&shifted, &path).is_err());
        shifted.mine_empty(2)?;
        shifted.broadcast_and_mine(parent, prefix + 2, miner)?;
        shifted.mine_empty(u32::from(delay) - 2)?;
        let closing = holder.inspect(&shifted, &path)?;
        ensure!(closing.blocks_before_refund == Some(1) && closing.pending[0].0 == *terminal);
        ensure!(ticket.relay(&shifted, &bytes)? == RefundStatus::Waiting(1));
        rejected_early(&shifted, refund)?;
        shifted.mine_empty(1)?;
        ensure!(holder.relay(&shifted, &path).is_err());
        ensure!(ticket.relay(&shifted, &bytes)? == RefundStatus::InMempool);
        shifted.mine_empty(1)?;
        ensure!(
            ticket.inspect(&shifted, &bytes)?
                == RefundStatus::Returned(OutputState::Available { confirmations: 1 })
        );
        ensure!(holder.inspect(&shifted, &path).is_err());
        shifted.stop()?;
        println!(
            "{}",
            serde_json::json!({
                "channels":n,
                "funding_vbytes":parent.vsize(),"funding_sats":miner,"locked_sats":locked,
                "claim_vbytes":size,"claim_sats":cost,"payee_sats":paid,
                "sweep_vbytes":sweep.vsize(),"sweep_sats":sweep_fee,
                "refund_vbytes":refund.vsize(),"refund_sats":refund_fee,"refund_delay":delay
            })
        );
        Ok(())
    }
}

#[test]
#[ignore = "stock regtest with disposable fee keys, no payment proof"]
fn watch_a_refund_after_the_returned_coin_moves() -> Result<()> {
    use crate::trial::Sponsor;
    let (payer, key) = pair();
    let returned = Sponsor::generate();
    let contract = Contract {
        payer,
        payee: pair().0,
        change: returned.destination(),
        payout: [2; 32],
        refund_blocks: 3,
        release: Release::Mutual,
    };
    let node = RegtestNode::start(Engine::Stock)?;
    let owner = Sponsor::generate();
    let change = Sponsor::generate();
    node.mine(1, &owner.address())?;
    node.mine_empty(bitcoin::blockdata::constants::COINBASE_MATURITY)?;
    let source = Coin::at(&node.block(1)?.txdata[0], 0)?;
    let (funding, cost) =
        owner.fund(&source, &[contract.funding(120_000)?], change.destination())?;
    let lock = Coin::at(&funding, 1)?;
    let refund = contract.refund(&lock, &key)?;
    let backup = Backup::new(b"disposable refund observer")?;
    let (ticket, bytes) = contract.retain_refund(&backup, &lock, &refund)?;
    let check = |n: &RegtestNode| ticket.inspect(n, &bytes);
    ensure!(check(&node)? == RefundStatus::Unavailable);
    node.broadcast_and_mine(&funding, node.height()? + 1, cost)?;
    ensure!(check(&node)? == RefundStatus::Waiting(2));
    node.mine_empty(2)?;
    ensure!(ticket.relay(&node, &bytes)? == RefundStatus::InMempool);
    node.mine_empty(1)?;
    ensure!(check(&node)? == RefundStatus::Returned(OutputState::Available { confirmations: 1 }));
    let next = Sponsor::generate();
    let (spent, fee) = returned.fund(&Coin::at(&refund, 0)?, &[], next.destination())?;
    node.broadcast_and_mine(&spent, node.height()? + 1, fee)?;
    let by = spent.compute_txid();
    let moved = RefundStatus::Returned(OutputState::Spent(by));
    ensure!(ticket.relay(&node, &bytes)? == moved);
    node.check_rollback(node.height()?, |short| {
        ensure!(
            check(short)?
                == RefundStatus::Returned(OutputState::PendingSpend {
                    confirmations: 1,
                    by,
                })
        );
        Ok(())
    })?;
    ensure!(check(&node)? == moved);
    node.stop()
}

#[test]
fn retained_refund_requires_the_approved_deposit_and_return() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let round = round::read::<Branches>(&root.join("channel.json"))?;
    let delay = u16::try_from(round.expired.len())?;
    let last = |blocks: &[String]| -> Result<Transaction> {
        let raw = blocks.last().context("missing block")?;
        let decoded = crate::chain::Chain::decode(std::slice::from_ref(raw))?;
        Ok(only_payment(&decoded[0])?.clone())
    };
    let lock = Coin::at(&last(&round.funding)?, 0)?;
    let refund = last(&round.expired)?;
    let close = last(&round.collected[..1])?;
    let terms = read_contract(&close, delay)?;
    let record = Backup::new(b"recorded timeout")?;
    assert!(RefundTicket::restore(&record, &lock).is_err());
    assert!(terms.retain_refund(&record, &lock, &close).is_err());
    let mut changed = refund.clone();
    changed.output[0].value -= Amount::ONE_SAT;
    assert!(terms.retain_refund(&record, &lock, &changed).is_err());
    let other = Contract {
        change: [0; 32],
        ..terms
    };
    assert!(other.retain_refund(&record, &lock, &refund).is_err());
    let wrong_delay = Contract {
        refund_blocks: delay + 1,
        ..terms
    };
    assert!(wrong_delay.retain_refund(&record, &lock, &refund).is_err());
    assert!(RefundTicket::restore(&record, &lock).is_err());
    let (ticket, bytes) = terms.retain_refund(&record, &lock, &refund)?;
    let mut wrong = lock.clone();
    wrong.point.vout += 1;
    assert!(RefundTicket::restore(&record, &wrong).is_err());
    assert_eq!(RefundTicket::restore(&record, &lock)?, (ticket, bytes));
    Ok(())
}

#[test]
#[ignore = "independent stock Core replay of the two alternative exit branches"]
fn replay_bilateral_close_and_expiry() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    round::read::<Branches>(&root.join("channel.json"))?.replay()
}

#[test]
#[ignore = "fresh disconnected regtest funding, signatures and private transfers"]
fn compare_bilateral_close_and_expiry() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    let path = root.join("channel.json");
    ensure!(!path.try_exists()?);
    Store::run("channel", &path, |store| {
        let key = |name: &str| Key::issue(store, name, Purpose::Individual);
        let buyer = party(store, "buyer")?;
        let seller = party(store, "seller")?;
        let secp = Secp256k1::new();
        let payout = key("payout")?;
        let terms = Contract {
            payer: PublicKey::from_secret_key(&secp, &buyer),
            payee: PublicKey::from_secret_key(&secp, &seller),
            payout: payout.address(),
            change: key("refund")?.address(),
            refund_blocks: 12,
            release: Release::Mutual,
        };
        let principal = 1_000_000;
        let wallet = Wallet::new();
        let recipient = Wallet::new();
        let credit = wallet.deposit(principal)?;
        let owner = key("source")?;
        let address = Address::p2wsh(&owner.script, Network::Regtest);
        let node = RegtestNode::matured(Engine::Stock, store, &[address])?;
        let subsidy = Coin::at(&node.block(1)?.txdata[0], 0)?;
        let outputs = funding(&subsidy, &[(terms, principal)], key("change")?.address())?;
        let funding = owner.sign(&subsidy, outputs.clone())?;
        let at = node.height()? + 1;
        let source = Coin::at(&funding, 0)?;
        let refund = terms.refund(&source, &buyer)?;
        terms.retain_refund(&store.existing("buyer")?, &source, &refund)?;
        node.broadcast_and_mine(&funding, at, verify_payment(&subsidy, &funding, &outputs)?)?;
        let policy = Policy {
            confirmations: 1,
            claim_blocks: 3,
        };
        let open =
            |node: &RegtestNode| terms.open(node, policy, at, source.clone(), credit.clone());
        let mut issuer = open(&node)?;
        let mut holder = open(&node)?;
        rejected_early(&node, &refund)?;
        let mut latest: Option<Receipt> = None;
        let payer_key = store.existing("buyer")?;
        let saved_key = store.existing("seller")?;
        let view = recipient.incoming_view();
        let mut total = 0;
        let mut private_bytes = 0;
        for n in 0..8 {
            let amount = 20_000 + n;
            let (advanced, sent, offer) = issuer.send(
                &node,
                &wallet,
                &payer_key,
                Order {
                    previous: total,
                    amount,
                    recipient: recipient.delivery(None),
                },
            )?;
            issuer = advanced;
            if n == 3 {
                let (resumed, last) = open(&node)?.resume_sender(&node, &payer_key, Some(sent))?;
                let (saved, bytes) = last.context("missing outgoing message")?;
                ensure!(saved == sent && bytes == offer);
                ensure!(issuer.ledger.pool() == resumed.ledger.pool());
                issuer = resumed;
            }
            let incoming = offer.clone();
            assert!(holder.incoming(&view, &incoming, amount + 1).is_err());
            assert_eq!(holder.paid_sats(), total);
            let (next, receipt) = holder.accept(&node, &view, &saved_key, incoming, amount)?;
            holder = next;
            total += amount;
            assert!(holder.incoming(&view, &offer, amount).is_err());
            assert_eq!(holder.paid_sats(), total);
            assert_eq!(holder.ledger.pool(), issuer.ledger.pool());
            assert_eq!(receipt.paid, total);
            if let Some(previous) = latest {
                assert!(
                    previous
                        .collect(&node, &terms, &source, policy, &saved_key)
                        .is_err()
                );
            }
            if n == 3 {
                // An interruption after saving a payment, before returning a receipt.
                drop(holder);
                let (recovered, head) =
                    open(&node)?.resume(&node, &view, &store.existing("seller")?, latest)?;
                ensure!(head == Some(receipt) && recovered.ledger.pool() == issuer.ledger.pool());
                holder = recovered;
            }
            private_bytes += offer.payment.len() + offer.signature.len();
            latest = Some(receipt);
        }
        println!("8 private approvals: {private_bytes} payment and signature bytes");
        ensure!(recipient.scan(&holder.ledger)?.balance()? == total);
        ensure!(wallet.scan(&issuer.ledger)?.balance()? == principal - total);
        let prefix = node.blocks(at)?;
        let deadline = holder.first_refund_height()?;
        let latest = latest.context("no receipt")?;
        let mut changed = latest;
        changed.paid += 1;
        assert!(
            changed
                .collect(&node, &terms, &source, policy, &saved_key)
                .is_err()
        );
        let missing = Backup::new(&seller.secret_bytes())?;
        assert!(
            open(&node)?
                .resume(&node, &view, &missing, Some(latest))
                .is_err()
        );
        drop((issuer, holder, wallet, recipient, saved_key, view));
        let retained: Receipt =
            glyphteck_delivery::local::decode(&glyphteck_delivery::local::encode(&latest)?)?;
        let restored = store.existing("seller")?;
        let close = retained.collect(&node, &terms, &source, policy, &restored)?;
        ensure!(
            !close.in_mempool && close.blocks_before_refund == u32::from(terms.refund_blocks) - 1
        );
        let tx = close.transaction;
        node.broadcast_and_mine(&tx, at + 1, terms.fee(false)?)?;
        ensure!(node.policy_rejection(&refund)?.is_some());
        assert!(
            retained
                .collect(&node, &terms, &source, policy, &restored)
                .is_err()
        );
        let coin = Coin::at(&tx, 0)?;
        node.check_rollback(at + 1, |short| {
            ensure!(short.unspent(&source)? && !short.unspent(&coin)?);
            let claim = retained.collect(short, &terms, &source, policy, &restored)?;
            ensure!(claim.transaction == tx);
            println!(
                "reorg returned the payment to mempool: {}",
                claim.in_mempool
            );
            Ok(())
        })?;
        let mut sweep_outputs = vec![pay(key("cash")?.address(), 0)];
        sweep_outputs[0].value = Amount::from_sat(coin.sats() - fee(&sweep_outputs));
        let sweep = payout.sign(&coin, sweep_outputs.clone())?;
        node.broadcast_and_mine(
            &sweep,
            at + 2,
            verify_payment(&coin, &sweep, &sweep_outputs)?,
        )?;
        let collected = node.blocks(at + 2)?.split_off(at as usize);
        node.stop()?;

        let timeout = RegtestNode::import(Engine::Stock, &prefix)?;
        timeout.mine_empty(deadline - at - 2)?;
        rejected_early(&timeout, &refund)?;
        assert!(open(&timeout).is_err());
        ensure!(
            retained
                .collect(&timeout, &terms, &source, policy, &restored)?
                .transaction
                == tx
        );
        timeout.mine_empty(1)?;
        assert!(
            retained
                .collect(&timeout, &terms, &source, policy, &restored)
                .is_err()
        );
        timeout.broadcast_and_mine(&refund, deadline, terms.fee(true)?)?;
        let expired = timeout.blocks(deadline)?.split_off(at as usize);
        timeout.stop()?;
        let branches = Branches {
            funding: prefix,
            collected,
            expired,
        };
        branches.replay()?;
        round::save(&path, &branches)
    })
}
// Equal principal and payee amounts to the flat and binary tree experiments.
// One payment per independent channel. No payee ever receives the other
// channel's payment proof or needs an unrelated payee's signature.
#[test]
#[ignore = "fresh disconnected PQSB parent, independent claims, refund and collection"]
fn compare_independent_channels() -> Result<()> {
    use crate::ledger::{DepositKind, Envelope};
    use glyphteck_delivery::local::encode;
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("target/independent.json");
    ensure!(!path.try_exists()?);
    Store::run("independent", &path, |store| {
        let count = 8;
        let amount = 20_000u64;
        let principal = 22_500u64;
        let delay = 24u16;
        let policy = Policy {
            confirmations: 1,
            claim_blocks: 3,
        };
        let public = |k: &SecretKey| PublicKey::from_secret_key(&Secp256k1::new(), k);
        let key = |name: &str| Key::issue(store, name, Purpose::Individual);
        let wallets = |name: &str| {
            Wallet::from_backup(
                &store.record(name, || Ok(Zeroizing::new(Wallet::new().backup().to_vec())))?,
            )
        };
        let mut contracts = vec![];
        let mut recipients = vec![];
        for i in 0..count {
            let recipient = key(&format!("destination-{i}"))?;
            contracts.push((
                Contract {
                    payer: public(&party(store, &format!("payer-{i}"))?),
                    payee: public(&party(store, &format!("payee-{i}"))?),
                    change: key(&format!("return-{i}"))?.address(),
                    payout: recipient.address(),
                    release: Release::Mutual,
                    refund_blocks: delay,
                },
                principal,
            ));
            recipients.push(recipient);
        }
        let source = key("funding-source")?;
        let address = Address::p2wsh(&source.script, Network::Regtest);
        let node = RegtestNode::matured(Engine::Stock, store, &[address])?;
        let coin = Coin::at(&node.block(1)?.txdata[0], 0)?;
        let outputs = funding(&coin, &contracts, key("funding-change")?.address())?;
        let tx = source.sign(&coin, outputs.clone())?;
        let at = node.height()? + 1;
        let mut refunds = vec![];
        for (i, (terms, _)) in contracts.iter().enumerate() {
            let id = format!("payer-{i}");
            let point = Coin::at(&tx, i)?;
            let refund = terms.refund(&point, &party(store, &id)?)?;
            terms.retain_refund(&store.existing(&id)?, &point, &refund)?;
            refunds.push(refund);
        }
        node.broadcast_and_mine(&tx, at, verify_payment(&coin, &tx, &outputs)?)?;
        let prefix = node.blocks(at)?;
        let mut approvals = vec![];
        let mut watch = Vec::new();
        let mut private = 0;
        for (i, (&(terms, capacity), refund)) in contracts.iter().zip(refunds).enumerate() {
            let lock = Coin::at(&tx, i)?;
            let payee = store.existing(&format!("payee-{i}"))?;
            let sender = wallets(&format!("sending-{i}"))?;
            let recipient = wallets(&format!("receiving-{i}"))?;
            let anchor = encode(&(lock.clone(), capacity, recipient.owner(), amount))?;
            let credit = store.remember(&format!("credit-{i}"), &anchor, || {
                sender.issue(capacity, DepositKind::Derived)?.encode()
            })?;
            let Envelope::Deposit(opening) = Envelope::decode(&credit)? else {
                anyhow::bail!("no credit")
            };
            let open = || terms.open(&node, policy, at, lock.clone(), opening.clone());
            let payer_key = store.existing(&format!("payer-{i}"))?;
            let order = || Order {
                previous: 0,
                amount,
                recipient: recipient.with_change(),
            };
            let (issuer, sent, offer) = open()?.send(&node, &sender, &payer_key, order())?;
            if i == 0 {
                // No transport acknowledgement. Opening against the same
                // funded coin must recover the first authorization exactly.
                let (resume, pending) = open()?.resume_sender(&node, &payer_key, None)?;
                let (restored, copy) = pending.context("missing saved offer")?;
                ensure!(copy == offer && restored == sent);
                ensure!(issuer.ledger.pool() == resume.ledger.pool());
                ensure!(resume.send(&node, &sender, &payer_key, order()).is_err());
                let (_, again, same) = open()?.send(&node, &sender, &payer_key, order())?;
                ensure!(same == offer && sent == again);
                let changed = Order {
                    recipient: Wallet::new().with_change(),
                    ..order()
                };
                ensure!(open()?.send(&node, &sender, &payer_key, changed).is_err());
                let mut wrong = sent;
                wrong.paid += 1;
                ensure!(
                    open()?
                        .resume_sender(&node, &payer_key, Some(wrong))
                        .is_err()
                );
                ensure!(open()?.resume_sender(&node, &payee, Some(sent)).is_err());
            }
            private += credit.len() + offer.payment.len() + offer.signature.len();
            let view = recipient.incoming_view();
            let (holder, receipt) = open()?.accept(&node, &view, &payee, offer.clone(), amount)?;
            ensure!(holder.ledger.pool() == issuer.ledger.pool() && receipt.paid == amount);
            ensure!(sender.scan(&issuer.ledger)?.balance()? == capacity - amount);
            let (ticket, package) = receipt.delegate(&node, &terms, &lock, policy, &payee)?;
            if i == 0 {
                let (same, bytes) = receipt.delegate(&node, &terms, &lock, policy, &payee)?;
                ensure!(same.0 == ticket.0 && bytes == package);
                let (closed, last) = open()?.resume(&node, &view, &payee, Some(receipt))?;
                ensure!(last == Some(receipt));
                let error = closed
                    .accept(&node, &view, &payee, offer, amount)
                    .err()
                    .context("accepted update after terminal release")?;
                ensure!(error.to_string().contains("terminal claim"));
                let mut changed = package.clone();
                changed[0] ^= 1;
                ensure!(ticket.relay(&node, &changed).is_err());
            }
            watch.push((ticket, package));
            rejected_early(&node, &refund)?;
            approvals.push((lock, receipt, refund));
        }
        println!(
            "{} separate channels with {private} private credit, payment and signature bytes",
            contracts.len()
        );
        // The first payee can relay while every other payee is absent.
        // Later payees can return even after the earlier outputs are spent.
        let mut first = None;
        for (i, (lock, receipt, _)) in approvals.iter().enumerate() {
            let t = &contracts[i].0;
            let backup = store.existing(&format!("payee-{i}"))?;
            ensure!(
                receipt
                    .collect(
                        &node,
                        t,
                        lock,
                        policy,
                        &store.existing(&format!("payee-{}", (i + 1) % count))?
                    )
                    .is_err()
            );
            let claim = receipt.collect(&node, t, lock, policy, &backup)?;
            ensure!(!claim.in_mempool);
            let (ticket, package) = &watch[i];
            let height = node.height()? + 1;
            let first_release = ticket.relay(&node, package)?;
            ensure!(first_release.pending.is_empty() && first_release.in_mempool == 1);
            ensure!(ticket.relay(&node, package)?.in_mempool == 1);
            node.mine_empty(1)?;
            ensure!(node.block(height)?.txdata[1] == claim.transaction);
            ensure!(ticket.relay(&node, package)?.unconfirmed() == 0);
            if i == 0 {
                node.check_rollback(height, |short| {
                    let state = ticket.relay(short, package)?;
                    ensure!(state.pending.is_empty() && state.in_mempool == 1);
                    Ok(())
                })?;
                ensure!(ticket.inspect(&node, package)?.unconfirmed() == 0);
                first = Some(Coin::at(&claim.transaction, 0)?);
            }
            for (waiting, _, _) in &approvals[i + 1..] {
                ensure!(node.unspent(waiting)?);
            }
        }
        let collected_coin = first.context("no claims")?;
        let cash = crate::settlement::sweep(&collected_coin, key("collected")?.address())?;
        let sweep = recipients.remove(0).sign(&collected_coin, cash.clone())?;
        node.broadcast_and_mine(
            &sweep,
            node.height()? + 1,
            verify_payment(&collected_coin, &sweep, &cash)?,
        )?;
        let collected = node.blocks(node.height()?)?.split_off(at as usize);
        node.stop()?;

        let timeout = RegtestNode::import(Engine::Stock, &prefix)?;
        for raw in &collected[..count - 1] {
            timeout.submit_block(raw)?;
        }
        let deadline = at + u32::from(delay);
        timeout.mine_empty(deadline - 2 - timeout.height()?)?;
        let (lock, receipt, refund) = &approvals[count - 1];
        let last = &contracts[count - 1].0;
        let key = store.existing(&format!("payee-{}", count - 1))?;
        rejected_early(&timeout, refund)?;
        ensure!(
            receipt
                .collect(&timeout, last, lock, policy, &key)?
                .transaction
                .output[0]
                .value
                .to_sat()
                == amount
        );
        timeout.mine_empty(1)?;
        ensure!(receipt.collect(&timeout, last, lock, policy, &key).is_err());
        let (ticket, package) = watch.last().unwrap();
        ensure!(ticket.relay(&timeout, package).is_err());
        timeout.broadcast_and_mine(refund, deadline, last.fee(true)?)?;
        ensure!(ticket.relay(&timeout, package).is_err());
        let expired = timeout.blocks(deadline)?.split_off(at as usize);
        timeout.stop()?;
        let branches = Branches {
            funding: prefix,
            collected,
            expired,
        };
        branches.replay()?;
        round::save(&path, &branches)
    })
}

#[test]
#[ignore = "independent stock Core replay of separate payment channels"]
fn replay_independent_channels() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    round::read::<Branches>(&root.join("independent.json"))?.replay()
}
