//! The development mint, note encryption, proof and wallet scans use family A as published.
pub mod classical;

use crate::{
    funding::{self, Coin},
    publication::{ATTEMPTS, Publisher},
    regtest::Node,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, ScriptBuf, TxOut, blockdata::constants::COINBASE_MATURITY,
    consensus::encode::serialize_hex,
};
use ff::Field;
use glyphteck_bitcoin::bitcoin_keys::DirectKeys;
use rand::{rngs::OsRng, seq::SliceRandom};
use sba_circuit::TransferParams;
use sba_core::{Fp, address::Network, envelope::MintEnvelope, keys::Seed, note::NotePlaintext};
use sba_indexer::{
    ChainSource, Deployment, DevBoundary, Indexer, ReplayState,
    carrier::{CarrierMode, carrier_output},
};
use sba_wallet::{K_WALLET, Wallet, anchor_for};
use std::time::Instant;

const NAME: &str = "glyphteck-regtest";
pub const DEPOSITS: u32 = 3;
pub const VALUE: u64 = 10_000;
const PAYMENT: u64 = 7_000;
pub const WITHDRAWAL: u64 = 4_000;
const SETTLEMENT_DEPTH: u32 = 1;
// One coinbase per deposit and one for the independent publisher, then maturity.
pub const ACTIVATION: u32 = DEPOSITS + 1 + COINBASE_MATURITY + 1;
pub const FIRST_ATTEMPT: u32 = ACTIVATION + K_WALLET;
pub const BURN: u32 = FIRST_ATTEMPT + 1 + K_WALLET;
pub const PAYOUT: u32 = BURN + SETTLEMENT_DEPTH + 1;

pub fn profile(vault: &ScriptBuf) -> Result<Deployment> {
    development(vault, ACTIVATION, CarrierMode::OpReturn)
}

fn development(
    vault: &ScriptBuf,
    activation_height: u32,
    carrier: CarrierMode,
) -> Result<Deployment> {
    ensure!(vault.is_p2tr(), "expected a regtest taproot vault");
    // Pinned by the upstream Halo 2 verifying key vector in docs/TEST_VECTORS-A.md.
    let vk = "48f00aedb62e2590488f2a47c8153e7707826e2542d08d770b9af33c5bc8df2f";
    let mut transfer_vk_id = [0; 32];
    hex::decode_to_slice(vk, &mut transfer_vk_id)?;
    Ok(Deployment {
        profile: sba_core::PROFILE_VERSION.into(),
        family: sba_core::FAMILY.into(),
        name: NAME.into(),
        network: Network::Regtest,
        activation_height,
        const_salt: Deployment::derive_const_salt(NAME),
        transfer_k: sba_circuit::K,
        transfer_vk_id,
        window_w: 100,
        k_min: SETTLEMENT_DEPTH,
        anchor_depth: K_WALLET,
        boundary: Some(DevBoundary {
            vault_script_hex: vault.to_hex_string(),
            operator_address: None,
        }),
        carrier,
    })
}

fn balance(wallet: &mut Wallet, index: &Indexer) -> Result<u64> {
    wallet.scan(
        &index.deployment.const_salt_fp(),
        &index.state.events,
        &index.state.nullifiers,
    )?;
    Ok(wallet.balance())
}

fn fund(node: &Node, alice: &Wallet, vault: &ScriptBuf) -> Result<Publisher> {
    let mut recipients = vec![alice.default_address()];
    for _ in 1..DEPOSITS {
        recipients.push(Wallet::create(&mut OsRng, Network::Regtest, NAME).default_address());
    }
    recipients.shuffle(&mut OsRng);
    let mut deposits = Vec::new();
    for address in recipients {
        let mint = MintEnvelope {
            note: NotePlaintext {
                value: VALUE,
                d: address.d,
                rseed: Fp::random(OsRng),
            },
            pk_d: address.pk_d,
        };
        let coin = Coin::mine(node)?;
        deposits.push(coin.fund(vec![
            carrier_output(&mint.to_bytes()),
            TxOut {
                value: Amount::from_sat(VALUE),
                script_pubkey: vault.clone(),
            },
        ])?);
    }
    let publisher = Publisher::new(Coin::mine(node)?, vault)?;
    let miner = funding::address(&funding::wallet()?, 0)?;
    node.mine(COINBASE_MATURITY, &miner)?;
    for tx in &deposits {
        node.publish(tx)?;
    }
    node.publish(&publisher.parent)?;
    node.mine(K_WALLET, &miner)?;
    Ok(publisher)
}

fn anchor(index: &Indexer) -> Result<(u32, u64)> {
    let tip = index.state.last_height().context("no confirmed deposit")?;
    let height = anchor_for(tip, index.deployment.anchor_depth);
    Ok((
        height,
        index.state.size_at(height).context("unknown anchor")?,
    ))
}

fn pay(
    alice: &mut Wallet,
    bob: &Wallet,
    index: &Indexer,
    params: &TransferParams,
) -> Result<Vec<u8>> {
    let (anchor, size) = anchor(index)?;
    ensure!(anchor == ACTIVATION && size == DEPOSITS as u64);
    let built = alice.build_send(
        params,
        &index.deployment.const_salt,
        &index.state.tree,
        anchor,
        size,
        bob.default_address(),
        PAYMENT,
        &mut OsRng,
    )?;
    Ok(built.envelope.to_bytes())
}

// The dev vault has a signing key. The burn requests a payout but cannot enforce one.
fn redeem(
    node: &Node,
    index: &mut Indexer,
    params: &TransferParams,
    publisher: &Publisher,
    recipient: &mut Wallet,
    operator: DirectKeys,
) -> Result<()> {
    let miner = funding::address(&funding::wallet()?, 0)?;
    node.mine(BURN - 1 - node.rpc.tip()?.height, &miner)?;
    index.sync(&node.rpc)?;
    let destination = funding::wallet()?;
    let script = funding::address(&destination, 0)?.script_pubkey();
    let (height, size) = anchor(index)?;
    let burn = recipient.build_withdraw(
        params,
        &index.deployment.const_salt,
        &index.state.tree,
        height,
        size,
        WITHDRAWAL,
        script.as_bytes(),
        &mut OsRng,
    )?;
    node.publish(&publisher.sign(ATTEMPTS as u32, &burn.envelope.to_bytes())?)?;
    node.mine(1 + index.deployment.k_min, &miner)?;
    let report = index.sync(&node.rpc)?;
    ensure!(report.accepted == 1 && report.rejected == 0);
    let tip = report.tip.context("missing tip")?;
    let pending = index.state.pending_burns();
    let [request] = pending.as_slice() else {
        anyhow::bail!("expected one withdrawal")
    };
    ensure!(request.height + index.deployment.k_min <= tip);
    ensure!(request.amount == WITHDRAWAL && request.script == script.as_bytes());
    ensure!(balance(recipient, index)? == PAYMENT - WITHDRAWAL);

    let deposits = node.block(ACTIVATION)?;
    let mint = index.state.events.first().context("missing mint")?;
    let vault = funding::address(&operator, 0)?.script_pubkey();
    let coin = Coin::received(operator, &deposits.txdata[mint.tx_index as usize])?;
    let payment = TxOut {
        value: Amount::from_sat(request.amount),
        script_pubkey: script,
    };
    let payout = coin.spend(vec![payment], vault)?;
    let outflow = request.amount + payout.vsize() as u64;
    ensure!(
        index.state.backing(tip).covers(outflow, 0),
        "insufficient vault backing"
    );
    node.publish(&payout)?;
    let mined = node.rpc.block(&node.mine(1, &miner)?)?;
    index.sync(&node.rpc)?;
    ensure!(index.state.vault.is_released(&request.h_body));
    let paid = mined
        .txdata
        .iter()
        .find(|tx| **tx == payout)
        .context("missing payout")?;
    let spend = Coin::received(destination, paid)?.fund(vec![])?;
    node.require_spendable(&spend)?;
    Ok(())
}

/// This result belongs to the participants and is never serialized into a public bundle.
pub struct WalletScan {
    pub transfer_time: std::time::Duration,
    pub received: u64,
    pub change: u64,
    pub remaining: u64,
}

/// Exercise payment, rollback, recovery and redemption with freshly generated regtest keys.
pub fn create() -> Result<(crate::Bundle, WalletScan)> {
    let operator = funding::wallet()?;
    let vault = funding::address(&operator, 0)?.script_pubkey();
    let deployment = profile(&vault)?;
    let params = deployment.params()?;
    let mut index = Indexer::new(deployment.clone(), params.verifier(), ReplayState::new());
    let payer = Seed::random(&mut OsRng);
    let receiver = Seed::random(&mut OsRng);
    let mut alice = Wallet::from_seed(payer.clone(), Network::Regtest, NAME);
    let mut bob = Wallet::from_seed(receiver.clone(), Network::Regtest, NAME);
    let node = Node::start()?;
    let publisher = fund(&node, &alice, &vault)?;
    let report = index.sync(&node.rpc)?;
    ensure!(report.accepted == DEPOSITS as usize && report.rejected == 0);
    ensure!(balance(&mut alice, &index)? == VALUE && balance(&mut bob, &index)? == 0);
    let start = Instant::now();
    let bytes = pay(&mut alice, &bob, &index, &params)?;
    let transfer_time = start.elapsed();

    // Identical private payment, first with a broken proof, then twice under fresh outpoints.
    let mut broken = bytes.clone();
    broken[sba_core::envelope::BODY_LEN] ^= 1;
    let miner = funding::address(&funding::wallet()?, 0)?;
    for (vout, payload) in [&broken, &bytes, &bytes].into_iter().enumerate() {
        node.publish(&publisher.sign(vout as u32, payload)?)?;
        node.mine(1, &miner)?;
    }
    index.sync(&node.rpc)?;
    ensure!(
        balance(&mut alice, &index)? == VALUE - PAYMENT && balance(&mut bob, &index)? == PAYMENT
    );
    let accepted = node.block(FIRST_ATTEMPT + 1)?.block_hash();
    node.invalidate(accepted)?;
    let rollback = index.sync(&node.rpc)?;
    ensure!(rollback.rolled_back_to == Some(FIRST_ATTEMPT));
    ensure!(balance(&mut alice, &index)? == VALUE && balance(&mut bob, &index)? == 0);
    node.reconsider(accepted)?;
    index.sync(&node.rpc)?;
    let mut recovered = Wallet::from_seed(receiver, Network::Regtest, NAME);
    let mut sender = Wallet::from_seed(payer, Network::Regtest, NAME);
    ensure!(
        balance(&mut recovered, &index)? == PAYMENT
            && balance(&mut sender, &index)? == VALUE - PAYMENT
    );
    ensure!(
        sender
            .sent
            .iter()
            .any(|note| !note.is_change && note.value == PAYMENT)
    );
    let received = recovered.balance();
    redeem(
        &node,
        &mut index,
        &params,
        &publisher,
        &mut recovered,
        operator,
    )?;
    let blocks = (1..=node.rpc.tip()?.height)
        .map(|height| Ok(serialize_hex(&node.block(height)?)))
        .collect::<Result<Vec<_>>>()?;
    node.stop()?;
    let scan = WalletScan {
        transfer_time,
        received,
        change: sender.balance(),
        remaining: recovered.balance(),
    };
    Ok((crate::Bundle { deployment, blocks }, scan))
}
