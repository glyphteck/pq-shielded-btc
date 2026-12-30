//! One owner per process. Each wallet imports the selected regtest blocks
//! into a fresh node. Only public blocks are written to the final recording.
use super::holder::{POLICY, key};
use super::*;
use crate::{
    channel::recording::{Branches, rejected_early},
    participant::Agent,
    pqsb::{Key, verify_payment},
    settlement::sweep,
};
use bitcoin::{Address, Network};
use glyphteck_delivery::recovery::Store;
use glyphteck_regtest::{Engine, round};
use std::{path::Path, time::Instant};

#[derive(Serialize, Deserialize)]
pub(crate) enum Task {
    Invoice(Vec<u64>),
    Send(OfflineInvoice, u64, u16),
    Accept(Vec<String>, Vec<u8>),
    Restore(OfflineReceipt, Vec<u8>),
    Collect(Vec<String>, OfflineReceipt, Vec<u8>),
}

impl Task {
    pub(crate) fn execute(self, store: &Store, seed: &Backup) -> Result<Vec<u8>> {
        match self {
            Self::Invoice(payments) => encode(&holder::issue(store, seed, &payments)?),
            Self::Send(invoice, capacity, delay) => {
                let signer = holder::channel_key(store)?;
                let returned = key(store, "return")?.address();
                let terms = holder::payer(&signer, returned, &invoice, delay)?;
                let owner = key(store, "source")?;
                let address = Address::p2wsh(&owner.script, Network::Regtest);
                let node = RegtestNode::matured(Engine::Stock, store, &[address])?;
                let coin = Coin::at(&node.block(1)?.txdata[0], 0)?;
                let orders = [InvoiceOrder {
                    invoice: &invoice,
                    signer: &signer,
                    terms,
                    capacity_sats: capacity,
                }];
                let change = key(store, "change")?.address();
                let review = InvoiceFunding::review(&coin, &orders, change, POLICY)?;
                let (parent, refunds) = review.sign(owner.backup())?;
                let [refund] = refunds.as_slice() else {
                    anyhow::bail!("expected one retained refund")
                };
                let at = node.height()? + 1;
                let source = Coin::at(&parent, 0)?;
                node.broadcast_and_mine(&parent, at, review.fee_sats())?;
                let wallet = Wallet::from_backup(seed)?;
                let opening = store.remember("opening", &encode(&source)?, || {
                    orders[0].opening(&wallet)
                })?;
                let channel = orders[0].open(&opening, &node, at, source)?;
                let start = Instant::now();
                let packet = invoice.send(channel, &node, &wallet, &signer)?;
                eprintln!(
                    "sender prepared {} sealed bytes in {:?}",
                    packet.len(),
                    start.elapsed()
                );
                let blocks = node.blocks(at)?;
                node.stop()?;
                encode(&(blocks, packet, refund, terms.fee(true)?))
            }
            Self::Accept(blocks, bytes) => {
                let node = RegtestNode::import(Engine::Stock, &blocks)?;
                let invoice = holder::issued(seed)?;
                let (wallet, signer) = holder::receiver(store, seed, &invoice)?;
                let start = Instant::now();
                let result = invoice.receive(&node, POLICY, &wallet, &signer, &bytes)?;
                eprintln!(
                    "recipient opened and verified the payment in {:?}",
                    start.elapsed()
                );
                node.stop()?;
                encode(&result)
            }
            Self::Restore(receipt, sealed) => {
                // No node, channel journal, signer or original delivery.
                let start = Instant::now();
                let wallet = Wallet::from_backup(seed)?;
                let (_, path, _) = receipt.restore(&wallet, &sealed)?;
                eprintln!(
                    "offline recovery and signature check in {:?}   {} receipt bytes   {} sealed bytes   {} signed bytes",
                    start.elapsed(),
                    encode(&receipt)?.len(),
                    sealed.len(),
                    path.len()
                );
                ensure!(receipt.restore(&Wallet::new(), &sealed).is_err());
                let mut changed = receipt.clone();
                changed.ticket.0[0] ^= 1;
                ensure!(changed.restore(&wallet, &sealed).is_err());
                ensure!(receipt.restore(&wallet, &sealed[1..]).is_err());
                encode(&())
            }
            Self::Collect(blocks, receipt, sealed) => {
                let (ticket, path, review) =
                    receipt.restore(&Wallet::from_backup(seed)?, &sealed)?;
                let expected = review.payout;
                let owner = Key::restore(store.existing("payout")?)?;
                ensure!(expected.output == pay(owner.address(), receipt.amount()));
                let node = RegtestNode::import(Engine::Stock, &blocks)?;
                let at = node.height()?;
                let exit = ticket.relay(&node, &path)?;
                eprintln!(
                    "{} blocks before refund",
                    exit.blocks_before_refund.context("missing deadline")?
                );
                ensure!(exit.in_mempool == 1 && exit.confirmed.is_none());
                node.mine_empty(1)?;
                ensure!(node.unspent(&expected)?);
                let outputs = sweep(&expected, key(store, "cash")?.address())?;
                let tx = owner.sign(&expected, outputs.clone())?;
                node.broadcast_and_mine(&tx, at + 2, verify_payment(&expected, &tx, &outputs)?)?;
                ensure!(node.unspent(&Coin::at(&tx, 0)?)?);
                ensure!(
                    ticket.inspect(&node, &path)?.confirmed
                        == Some(OutputState::Spent(tx.compute_txid()))
                );
                let collected = node.blocks(at + 2)?.split_off(at as usize);
                node.stop()?;
                encode(&collected)
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    payments_sats: Vec<u64>,
    capacity_sats: u64,
    refund_blocks: u16,
}

#[derive(Debug, Serialize)]
pub struct OfflineBudget {
    pub sealed_bytes: usize,
    pub costs: ChannelCosts,
    pub collected_sats: u64,
    pub returned_sats: u64,
}

impl Plan {
    fn budget(&self) -> Result<OfflineBudget> {
        use bitcoin::secp256k1::{Parity, XOnlyPublicKey, constants::GENERATOR_X};
        funding_plan::check_delay(POLICY, self.refund_blocks)?;
        ensure!(
            u64::from(self.refund_blocks) <= round::LIMIT / 1024,
            "recording too long"
        );
        let amount = funded_total(&self.payments_sats, self.capacity_sats)?;
        // The script length depends on the actual CSV delay. Two distinct
        // public points price the real script without making a wallet.
        let x = XOnlyPublicKey::from_slice(&GENERATOR_X)?;
        let terms = Contract {
            payer: PublicKey::from_x_only_public_key(x, Parity::Even),
            payee: PublicKey::from_x_only_public_key(x, Parity::Odd),
            payout: [1; 32],
            change: [2; 32],
            refund_blocks: self.refund_blocks,
            release: Release::Mutual,
        };
        let source = Coin {
            point: bitcoin::OutPoint::null(),
            output: pay([0; 32], crate::plan::SUBSIDY),
        };
        let outputs = funding(&source, &[(terms, self.capacity_sats)], [3; 32])?;
        check_collection(outputs[1].value.to_sat()).context("uncollectable change")?;
        let costs = ChannelCosts {
            channels: 1,
            locked_sats: outputs[0].value.to_sat(),
            payee_sats: amount,
            funding_sats: crate::pqsb::fee(&outputs),
            claim_sats: terms.fee(false)?,
            sweep_sats: crate::settlement::collection_fee(),
            refund_sats: terms.fee(true)?,
            refund_delay: self.refund_blocks,
        };
        Ok(OfflineBudget {
            sealed_bytes: width(self.payments_sats.len()) + OVERHEAD,
            collected_sats: amount - costs.sweep_sats,
            returned_sats: costs.locked_sats - costs.refund_sats,
            costs,
        })
    }
}

pub fn quote_offline(plan: &Path) -> Result<OfflineBudget> {
    round::read::<Plan>(plan)?.budget()
}

/// One asynchronous delivery. Each temporary agent is joined before the
/// next one starts. The sender never learns the receiver's signed close.
pub fn create_offline(plan: &Path, path: &Path) -> Result<()> {
    let plan: Plan = round::read(plan)?;
    let delay = plan.refund_blocks;
    let expected = plan.budget()?;
    round::create(
        "offline",
        path,
        |store| {
            store.remember("plan", &encode(&plan)?, || Ok(()))?;
            let invoice: OfflineInvoice =
                Agent::start(store, "receiver")?.offline(Task::Invoice(plan.payments_sats))?;
            let (funding, packet, refund, fee): (Vec<String>, Vec<u8>, Transaction, u64) =
                Agent::start(store, "sender")?.offline(Task::Send(
                    invoice,
                    plan.capacity_sats,
                    delay,
                ))?;
            ensure!(packet.len() == expected.sealed_bytes, "wrong packet size");
            // No sender, sender backup or monitoring service after this point.
            let receiver = || Agent::resume(store, "receiver");
            let (receipt, sealed): (OfflineReceipt, Vec<u8>) =
                receiver()?.offline(Task::Accept(funding.clone(), packet))?;
            ensure!(receipt.amount() == expected.costs.payee_sats);
            let () = receiver()?.offline(Task::Restore(receipt.clone(), sealed.clone()))?;
            let collected = receiver()?.offline(Task::Collect(funding.clone(), receipt, sealed))?;
            // Separately replay the outcome when nobody claims in time.
            let node = RegtestNode::import(Engine::Stock, &funding)?;
            node.mine_empty(u32::from(delay) - 2)?;
            rejected_early(&node, &refund)?;
            node.mine_empty(1)?;
            let deadline = node.height()? + 1;
            node.broadcast_and_mine(&refund, deadline, fee)?;
            let expired = node.blocks(deadline)?.split_off(funding.len());
            node.stop()?;
            Ok(Branches {
                funding,
                collected,
                expired,
            })
        },
        |branches| {
            ensure!(
                branches.costs()? == expected.costs,
                "channel differs from quote"
            );
            Ok(())
        },
    )
}

pub fn replay_offline(path: &Path) -> Result<()> {
    round::read::<Branches>(path)?.replay()
}
