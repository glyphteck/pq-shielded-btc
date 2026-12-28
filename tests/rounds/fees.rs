//! Disposable stock-chain fee approvals. No payment proof or PQSB search.
use super::*;
use crate::{channel::fanout::RootFee, trial::FeeStatus};
use bitcoin::blockdata::constants::COINBASE_MATURITY;
use glyphteck_delivery::recovery::Store;
use glyphteck_regtest::Engine;

#[test]
#[ignore = "requires stock bitcoind and disposable regtest keys"]
fn prepaid_exit_rechecks_the_branch_and_returns_spendable_change() -> Result<()> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("fees-{}", std::process::id()));
    Store::run("fees", &path, |store| {
        let payer = || Sponsor::saved(store, "fee-input");
        let source = Sponsor::generate();
        let payee = Sponsor::generate();
        let change = Sponsor::generate();
        let node = RegtestNode::start(Engine::Stock)?;
        node.mine(1, &source.address())?;
        node.mine(1, &payer()?.address())?;
        node.mine_empty(COINBASE_MATURITY)?;
        let funding = node.blocks(node.height()?)?;
        let input = Coin::at(&node.block(1)?.txdata[0], 0)?;
        let coin = Coin::at(&node.block(2)?.txdata[0], 0)?;
        let anchor = RootFee::Anchor.output().context("missing anchor")?;
        let (root, fee) = source.fund(&input, &[anchor], payee.destination())?;
        // This short-lived route exercises the fee policy independently of
        // the full split signatures exercised by the anchored tree replay.
        let route = Route {
            sources: vec![input],
            policy: Policy {
                confirmations: 1,
                claim_blocks: 1,
            },
            refund_blocks: u16::try_from(node.height()? + 3)?,
            steps: vec![Step {
                tx: root.clone(),
                fee,
            }],
            payout: Coin::at(&root, 0)?,
        };
        let (ticket, path) = route.ticket(&node)?;
        let approve = |limit| {
            ticket.sponsor(
                &node,
                &path,
                payer()?,
                &FeeBudget {
                    source: &coin,
                    change: change.destination(),
                    max_sats: limit,
                },
                5,
            )
        };
        let refused = approve(1).err().context("exceeded sponsor limit")?;
        ensure!(refused.to_string().contains("outside sponsor budget"));
        let cap = 5_000;
        let (fee_ticket, bytes) = approve(cap)?;
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() ^= 1;
        ensure!(fee_ticket.relay(&node, &bad).is_err());
        ensure!(fee_ticket.inspect(&node, &bytes)? == FeeStatus::Ready);
        let alternative = || RegtestNode::import(Engine::Stock, &funding);

        let confirmed = alternative()?;
        confirmed.broadcast_and_mine(&root, confirmed.height()? + 1, fee)?;
        ensure!(fee_ticket.relay(&confirmed, &bytes)? == FeeStatus::Unneeded);
        ensure!(confirmed.unspent(&coin)?);
        ensure!(
            confirmed
                .pending_spends(&[coin.point])?
                .spender(coin.point)
                .is_none()
        );
        confirmed.stop()?;

        let late = alternative()?;
        late.mine_empty(3)?;
        ensure!(fee_ticket.relay(&late, &bytes).is_err());
        ensure!(late.unspent(&coin)?);
        late.stop()?;

        let busy = alternative()?;
        let (other, other_fee) = payer()?.fund(&coin, &[], change.destination())?;
        busy.admit(&other, other_fee)?;
        ensure!(fee_ticket.relay(&busy, &bytes).is_err());
        busy.mine_empty(1)?;
        ensure!(fee_ticket.relay(&busy, &bytes).is_err());
        busy.stop()?;

        node.admit(&root, fee)?;
        ensure!(fee_ticket.inspect(&node, &bytes)? == FeeStatus::ParentPending);
        for _ in 0..2 {
            ensure!(fee_ticket.relay(&node, &bytes)? == FeeStatus::Pending);
        }
        node.mine_empty(1)?;
        let at = node.height()?;
        ensure!(fee_ticket.relay(&node, &bytes)? == FeeStatus::Paid);
        node.check_rollback(at, |short| {
            ensure!(matches!(
                fee_ticket.inspect(short, &bytes)?,
                FeeStatus::Ready | FeeStatus::ParentPending | FeeStatus::Pending
            ));
            Ok(())
        })?;
        ensure!(fee_ticket.inspect(&node, &bytes)? == FeeStatus::Paid);
        let child = node.confirmed_spend(&coin)?.context("missing fee spend")?;
        let returned = Coin::at(&child, 0)?;
        ensure!((1..=cap).contains(&(coin.sats() - returned.sats())));
        ensure!(returned.output.script_pubkey == change.address().script_pubkey());
        let next = Sponsor::generate();
        let (spend, cost) = change.fund(&returned, &[], next.destination())?;
        node.broadcast_and_mine(&spend, at + 1, cost)?;
        ensure!(node.unspent(&Coin::at(&spend, 0)?)? && !node.unspent(&returned)?);
        ensure!(node.unspent(&route.payout)?);
        ensure!(fee_ticket.inspect(&node, &bytes)? == FeeStatus::Paid);
        println!(
            "prepaid exit {} bytes, sponsor paid {} sats, change spent",
            bytes.len(),
            coin.sats() - returned.sats()
        );
        node.stop()
    })
}
