//! Two owners, two real funding transactions, one preimage. No coins or
//! data leave either of these disconnected stock regtest histories.
use super::*;
use crate::{
    channel::tests::{Branches, only_payment, party, rejected_early},
    ledger::Envelope,
    pqsb::{Key, Purpose, fee, verify_payment},
};
use bitcoin::{Address, Network};
use glyphteck_delivery::recovery::Store;
use glyphteck_regtest::{Engine, round};
use rand::{TryRng, rngs::SysRng};
use std::path::PathBuf;
use zeroize::Zeroizing;

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/exchange.json")
}

#[test]
#[ignore = "fresh PQSB funding, private payment and two competing histories"]
fn verify_conditional_exchange_and_refunds() -> Result<()> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/exchange.json");
    ensure!(!path.try_exists()?);
    Store::run("exchange", &path, |store| {
        let key = |name: &str| Key::issue(store, name, Purpose::Individual);
        let public = |k: &SecretKey| PublicKey::from_secret_key(&Secp256k1::new(), k);
        let payer = party(store, "payer")?;
        let receiver = party(store, "payee")?;
        let redeem_key = party(store, "redeem")?;
        let return_key = party(store, "return")?;
        let preimage = store
            .record("swap-secret", || {
                let mut bytes = Zeroizing::new(vec![0; 32]);
                SysRng
                    .try_fill_bytes(&mut bytes)
                    .map_err(|_| anyhow::anyhow!("random source unavailable"))?;
                Ok(bytes)
            })?
            .reopen()?
            .recover()?;
        let raw: &[u8; 32] = preimage.as_slice().try_into()?;
        let hash = sha256::Hash::hash(raw).to_byte_array();
        let first = Contract {
            payer: public(&payer),
            payee: public(&receiver),
            payout: key("payout")?.address(),
            change: key("return-payout")?.address(),
            refund_blocks: 24,
            release: Release::Preimage(hash),
        };
        let second = Counterpayment {
            hash,
            redeemer: public(&redeem_key),
            refunder: public(&return_key),
            sats: 40_000,
            refund_blocks: 10,
        };
        let p = key("source-a")?;
        let q = key("source-b")?;
        let addresses = [&p, &q].map(|k| Address::p2wsh(&k.script, Network::Regtest));
        let node = RegtestNode::matured(Engine::Stock, store, &addresses)?;
        let prepare =
            |owner: Key, index: u32, output: TxOut, change| -> Result<(Lock, Transaction, u64)> {
                let source = Coin::at(&node.block(index)?.txdata[0], 0)?;
                let mut outputs = vec![output, pay(change, 0)];
                outputs[1].value =
                    Amount::from_sat(source.sats() - outputs[0].value.to_sat() - fee(&outputs));
                let tx = owner.sign(&source, outputs.clone())?;
                let cost = verify_payment(&source, &tx, &outputs)?;
                let height = node.height()? + 1;
                Ok((
                    Lock {
                        coin: Coin::at(&tx, 0)?,
                        height,
                    },
                    tx,
                    cost,
                ))
            };
        let principal = 150_000;
        let (a, parent_a, ca) =
            prepare(p, 1, first.funding(principal)?, key("a-change")?.address())?;
        let va = parent_a.vsize();
        let refund_a = first.refund(&a.coin, &payer)?;
        let (watch_a, bytes_a) =
            first.retain_refund(&store.existing("payer")?, &a.coin, &refund_a)?;
        node.broadcast_and_mine(&parent_a, a.height, ca)?;
        let wallet = |name: &str| {
            Wallet::from_backup(
                &store.record(name, || Ok(Zeroizing::new(Wallet::new().backup().to_vec())))?,
            )
        };
        let owner = wallet("sender-notes")?;
        let recipient = wallet("receiver-notes")?;
        let policy = Policy {
            confirmations: 2,
            claim_blocks: 3,
        };
        let saved = store.remember("exchange-credit", &receipt::binding(&a.coin), || {
            Envelope::Deposit(owner.deposit(principal)?).encode()
        })?;
        let Envelope::Deposit(credit) = Envelope::decode(&saved)? else {
            anyhow::bail!("missing credit")
        };
        let open = || first.open(&node, policy, a.height, a.coin.clone(), credit.clone());
        assert!(open().is_err());
        node.mine_empty(1)?;
        let amount = 42_000;
        let (sender, sent, offer) = open()?.send(
            &node,
            &owner,
            &store.existing("payer")?,
            Order {
                previous: 0,
                recipient: recipient.delivery(None),
                amount,
            },
        )?;
        let incoming = recipient.incoming_view();
        assert!(
            open()?
                .accept(
                    &node,
                    &incoming,
                    &store.existing("payee")?,
                    offer.clone(),
                    amount
                )
                .is_err()
        );
        assert!(
            sender
                .offer(&node, &owner, &payer, recipient.delivery(None), 1)
                .is_err()
        );
        for invalid in [
            Counterpayment {
                refund_blocks: 23,
                ..second
            },
            Counterpayment {
                refund_blocks: 1,
                ..second
            },
            Counterpayment {
                hash: [0; 32],
                ..second
            },
            Counterpayment {
                refunder: first.payer,
                ..second
            },
        ] {
            assert!(
                open()?
                    .hold(&node, &incoming, &receiver, &offer, amount, invalid)
                    .is_err()
            );
        }
        let held = open()?.hold(&node, &incoming, &receiver, &offer, amount, second)?;
        let (b, parent_b, cb) = prepare(q, 2, held.funding(&node)?, key("b-change")?.address())?;
        let vb = parent_b.vsize();
        let destination = key("cash")?.address();
        let back = key("b-refund")?.address();
        let refund_b = second.refund(&b.coin, &return_key, back)?;
        let (watch_b, bytes_b) =
            second.retain_refund(&store.existing("return")?, &b.coin, back, &refund_b)?;
        let payee = store.existing("payee")?;
        assert!(
            held.retain(&node, &store.existing("payer")?, &b.coin)
                .is_err()
        );
        let ticket = held.retain(&node, &payee, &b.coin)?;
        ensure!(held.retain(&node, &payee, &b.coin)? == ticket);
        let mut different = b.coin.clone();
        different.point.vout += 1;
        assert!(held.retain(&node, &payee, &different).is_err());
        drop(held);
        drop(payee);
        drop(recipient);
        drop(owner);
        let receipt = decode::<ExchangeReceipt>(&encode(&ticket)?)?;
        drop(sender);
        let watch = receipt.delegate(&store.existing("payee")?)?;
        assert!(receipt.delegate(&store.existing("payer")?).is_err());
        let mut damaged = watch.clone();
        damaged[1] ^= 1;
        assert!(receipt.inspect(&node, &damaged).is_err());
        let mut wrong = receipt;
        wrong.0[0] ^= 1;
        assert!(wrong.inspect(&node, &watch).is_err());
        let inspect = |chain: &RegtestNode| receipt.inspect(chain, &watch);
        ensure!(matches!(inspect(&node)?, ExchangeStatus::Waiting { .. }));
        node.broadcast_and_mine(&parent_b, b.height, cb)?;
        let (sender, saved) =
            open()?.resume_sender(&node, &store.existing("payer")?, Some(sent))?;
        ensure!(saved == Some((sent, offer.clone())));
        ensure!(matches!(inspect(&node)?, ExchangeStatus::Waiting { .. }));
        let prefix = node.blocks(b.height)?;
        let redeemer = store.existing("redeem")?;
        assert!(
            second
                .redeem(&node, &sender, &b, &redeemer, destination, raw)
                .is_err()
        );
        node.mine_empty(1)?;
        let deadline_a = sender.first_refund_height()?;
        let deadline_b = b.height + u32::from(second.refund_blocks);
        rejected_early(&node, &refund_a)?;
        rejected_early(&node, &refund_b)?;
        assert!(
            second
                .redeem(&node, &sender, &b, &redeemer, destination, &[0; 32])
                .is_err()
        );
        assert!(
            second
                .redeem(
                    &node,
                    &sender,
                    &b,
                    &store.existing("return")?,
                    destination,
                    raw
                )
                .is_err()
        );
        assert!(
            second
                .redeem(&node, &open()?, &b, &redeemer, destination, raw)
                .is_err()
        );
        let redeemed = second.redeem(&node, &sender, &b, &redeemer, destination, raw)?;
        drop(redeemer);
        let redeem = |destination| {
            second.redeem(
                &node,
                &sender,
                &b,
                &store.existing("redeem")?,
                destination,
                raw,
            )
        };
        ensure!(redeem(destination)? == redeemed);
        assert!(redeem(back).is_err());
        let disclosed = node.height()? + 1;
        node.admit(&redeemed, second.fee(false)?)?;
        ensure!(redeem(destination)? == redeemed);
        ensure!(matches!(inspect(&node)?, ExchangeStatus::Waiting { .. }));
        node.mine_empty(1)?;
        let ExchangeStatus::Claimable(close) = inspect(&node)? else {
            anyhow::bail!("missing confirmed disclosure");
        };
        ensure!(!close.in_mempool && close.blocks_before_refund == deadline_a - disclosed - 1);
        let collected = close.transaction;
        node.admit(&collected, first.fee(false)?)?;
        let ExchangeStatus::Claimable(restored) = inspect(&node)? else {
            anyhow::bail!("missing pending claim");
        };
        ensure!(restored.in_mempool && restored.transaction == collected);
        node.mine_empty(1)?;
        ensure!(
            collected.output[0].value.to_sat() == amount
                && redeemed.output[0].value.to_sat() == second.sats
        );
        let ExchangeStatus::Collected {
            payout,
            state: OutputState::Available { confirmations },
        } = inspect(&node)?
        else {
            anyhow::bail!("missing confirmed close");
        };
        ensure!(payout == Coin::at(&collected, 0)? && confirmations == 1);
        node.check_rollback(disclosed, |short| {
            ensure!(short.unspent(&a.coin)? && short.unspent(&b.coin)?);
            ensure!(matches!(inspect(short)?, ExchangeStatus::Waiting { .. }));
            Ok(())
        })?;
        let complete = node.blocks(disclosed + 1)?;
        node.stop()?;
        let verified = RegtestNode::import(Engine::Stock, &complete)?;
        ensure!(
            verified.unspent(&Coin::at(&collected, 0)?)?
                && verified.unspent(&Coin::at(&redeemed, 0)?)?
        );
        ensure!(
            verified.policy_rejection(&refund_a)?.is_some()
                && verified.policy_rejection(&refund_b)?.is_some()
        );
        verified.stop()?;

        let timeout = RegtestNode::import(Engine::Stock, &prefix)?;
        timeout.mine_empty(deadline_b - b.height - 2)?;
        rejected_early(&timeout, &refund_b)?;
        ensure!(
            second
                .redeem(
                    &timeout,
                    &sender,
                    &b,
                    &store.existing("redeem")?,
                    destination,
                    raw
                )
                .is_err()
        );
        timeout.mine_empty(1)?;
        ensure!(watch_b.inspect(&timeout, &bytes_b)? == RefundStatus::Ready);
        timeout.broadcast_and_mine(&refund_b, deadline_b, second.fee(true)?)?;
        ensure!(matches!(inspect(&timeout)?, ExchangeStatus::Returned));
        timeout.mine_empty(deadline_a - deadline_b - 2)?;
        rejected_early(&timeout, &refund_a)?;
        timeout.mine_empty(1)?;
        ensure!(watch_a.inspect(&timeout, &bytes_a)? == RefundStatus::Ready);
        timeout.broadcast_and_mine(&refund_a, deadline_a, first.fee(true)?)?;
        ensure!(matches!(inspect(&timeout)?, ExchangeStatus::Returned));
        ensure!(
            timeout.unspent(&Coin::at(&refund_a, 0)?)?
                && timeout.unspent(&Coin::at(&refund_b, 0)?)?
        );
        let expired = timeout.blocks(deadline_a)?;
        timeout.stop()?;
        println!(
            "{}",
            serde_json::json!({
                "locked_sats":a.coin.sats()+b.coin.sats(), "funding_vbytes":va+vb,
                "success_vbytes":va+vb+redeemed.vsize()+collected.vsize(),
                "success_miner_sats":ca+cb+second.fee(false)?+first.fee(false)?,
                "timeout_vbytes":va+vb+refund_a.vsize()+refund_b.vsize(),
                "timeout_miner_sats":ca+cb+second.fee(true)?+first.fee(true)?,
                "private_payment_bytes":offer.payment.len(),"private_signature_bytes":offer.signature.len(),
            })
        );
        let n = prefix.len();
        ensure!(complete.starts_with(&prefix) && expired.starts_with(&prefix));
        let branches = Branches {
            collected: complete[n..].to_vec(),
            expired: expired[n..].to_vec(),
            funding: prefix,
        };
        replay(&branches)?;
        round::save(&path, &branches)
    })
}

/// Read both public branches. Core checks signatures, locktimes and the
/// two script paths. The public bytes do not prove the private offer.
fn replay(branches: &Branches) -> Result<()> {
    use crate::chain::Chain;
    let pair = |blocks: &[String]| -> Result<[(u32, Transaction); 2]> {
        let mut txs = Vec::new();
        for (i, block) in Chain::decode(blocks)?.iter().enumerate() {
            if block.txdata.len() > 1 {
                txs.push((u32::try_from(i + 1)?, only_payment(block)?.clone()));
            }
        }
        txs.try_into()
            .map_err(|_| anyhow::anyhow!("expected two exchange transactions"))
    };
    let [(first, a), (second, b)] = pair(&branches.funding)?;
    let prefix = u32::try_from(branches.funding.len())?;
    ensure!(first < second && second == prefix);
    let sources = Chain::decode(&branches.funding)?;
    let mut opening = 0;
    for (i, parent) in [&a, &b].into_iter().enumerate() {
        ensure!(parent.output.len() == 2 && parent.output[0].script_pubkey.is_p2wsh());
        let coin = Coin::at(&sources.get(i).context("missing source")?.txdata[0], 0)?;
        opening += verify_payment(&coin, parent, &parent.output)?;
    }
    let long = Coin::at(&a, 0)?;
    let short = Coin::at(&b, 0)?;
    let [(revealed, redemption), (closed, collection)] = pair(&branches.collected)?;
    let [(returned, short_refund), (refunded, long_refund)] = pair(&branches.expired)?;
    ensure!(revealed < closed && returned < refunded && revealed < returned && closed < refunded);
    let mut success = opening;
    let mut timeout = opening;
    for (coin, at, spend, refund, delay, items) in [
        (&short, second, &redemption, &short_refund, returned, 4usize),
        (&long, first, &collection, &long_refund, refunded, 5usize),
    ] {
        for tx in [spend, refund] {
            ensure!(tx.input.len() == 1 && tx.input[0].previous_output == coin.point);
        }
        let close = &spend.input[0].witness;
        let back = &refund.input[0].witness;
        ensure!(close.len() == items && close[items - 2] == [1]);
        ensure!(back.len() == 3 && back[1].is_empty() && back[2] == close[items - 1]);
        ensure!(refund.output.len() == 1 && spend.output.len() == if items == 4 { 1 } else { 3 });
        ensure!(
            refund.input[0].sequence == Sequence::from_height(u16::try_from(prefix + delay - at)?)
        );
        let fee = |tx: &Transaction| {
            tx.output.iter().try_fold(coin.sats(), |s, o| {
                s.checked_sub(o.value.to_sat())
                    .context("exchange overspend")
            })
        };
        success += fee(spend)?;
        timeout += fee(refund)?;
    }
    let secret = &redemption.input[0].witness[1];
    ensure!(secret.len() == 32 && collection.input[0].witness[2] == *secret);
    for (tail, paid) in [
        (&branches.collected, [&redemption, &collection]),
        (&branches.expired, [&short_refund, &long_refund]),
    ] {
        let mut blocks = branches.funding.clone();
        blocks.extend_from_slice(tail);
        let node = RegtestNode::import(Engine::Stock, &blocks)?;
        for (source, tx) in [&short, &long].into_iter().zip(paid) {
            ensure!(node.confirmed_spend(source)?.as_ref() == Some(tx));
            ensure!(node.unspent(&Coin::at(tx, 0)?)?);
        }
        ensure!(!node.unspent(&long)? && !node.unspent(&short)?);
        node.stop()?;
    }
    println!(
        "exchange funding {opening} sats, funding plus claims {success} sats, funding plus refunds {timeout} sats"
    );
    Ok(())
}

#[test]
#[ignore = "stock Core replay of the public conditional exchange and both refunds"]
fn replay_conditional_exchange() -> Result<()> {
    replay(&round::read(&path())?)
}
