//! Direct interoperability with both pinned upstream development protocols.
//! Same payments, real proofs and wallet scans on the same two stock carriers.
//! Development mints are public. The operator controls the backing coins.
//! Groth16 uses the upstream publicly seeded **test** setup, with no soundness
//! assurance. Never use this outside disconnected regtest.

mod groth16;
mod halo2;

use super::{NAME, PAYMENT, VALUE};
use crate::{
    funding::{self, Coin},
    regtest::Node,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Address, Amount, Block, Network as ChainNetwork, OutPoint, ScriptBuf, TxOut,
    blockdata::constants::COINBASE_MATURITY, consensus::encode::serialize_hex,
};
use rand::{RngCore, rngs::OsRng};
use sb_common::{
    carrier::{CarrierMode, carrier_output},
    chain::ChainSource,
    funding::{Chain, FundingWallet},
    witness::Commitment,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Halo2,
    Groth16,
}

struct Progress {
    accepted: usize,
    tip: Option<u32>,
    rollback: Option<u32>,
}

// The harness owns the Bitcoin schedule and measurements. Each upstream
// wallet, statement, key, proof, tree and index remains native to its family.
trait Protocol: Sized {
    const FAMILY: Family;
    const PREFIX: &'static [u8];
    const PROOF: usize;
    const DEPTH: u32;
    type Index;
    fn load(vault: &ScriptBuf, first: u32) -> Result<Self>;
    fn open(&self, vault: &ScriptBuf, first: u32, mode: CarrierMode) -> Result<Self::Index>;
    fn sync(index: &mut Self::Index, node: &Node) -> Result<Progress>;
    fn mint(seed: &[u8; 32]) -> Vec<u8>;
    fn send(
        &self,
        index: &Self::Index,
        from: &[u8; 32],
        to: &[u8; 32],
        count: usize,
    ) -> Result<Vec<u8>>;
    fn balance(index: &Self::Index, seed: &[u8; 32]) -> Result<u64>;
    fn verify(index: &Self::Index, schedule: &Schedule) -> Result<()>;
}

fn check_events(
    schedule: &Schedule,
    events: impl Iterator<Item = (u32, bool, bool, u64)>,
) -> Result<()> {
    let mut count = 0;
    for (i, (height, mint, transfer, value)) in events.enumerate() {
        if i < schedule.count {
            ensure!(mint && value == VALUE && height == schedule.first + i as u32);
        } else {
            ensure!(transfer && height == schedule.payment);
        }
        count += 1;
    }
    ensure!(count == 2 * schedule.count);
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pair {
    op_return: Vec<String>,
    witness: Vec<String>,
}

#[derive(Default, Serialize)]
pub struct Cost {
    pub vbytes: usize,
    pub miner_sats: u64,
    pub envelope_bytes: usize,
}

#[derive(Serialize)]
pub struct Reading {
    pub family: Family,
    pub carrier: CarrierMode,
    pub transfers: usize,
    pub proof_bytes_each: usize,
    pub mints: Cost,
    pub payments: Cost,
}

struct Schedule {
    count: usize,
    first: u32,
    payment: u32,
}

impl Schedule {
    fn new(count: usize, depth: u32) -> Result<Self> {
        ensure!((1..=32).contains(&count), "choose 1 to 32 transfers");
        let n = u32::try_from(count)?;
        // Separate mature sponsors for every mint and transfer. Mine every
        // mint at the same height on both chains to preserve tree order.
        let first = 2 * n + COINBASE_MATURITY + 1;
        Ok(Self {
            count,
            first,
            payment: first + n + depth - 1,
        })
    }
}

fn post(
    node: &Node,
    sponsor: Coin,
    mode: CarrierMode,
    envelope: &[u8],
    mut extra: Vec<TxOut>,
) -> Result<()> {
    let transactions = match mode {
        CarrierMode::OpReturn => {
            extra.insert(0, carrier_output(envelope));
            vec![sponsor.fund(extra)?]
        }
        CarrierMode::Witness => {
            let mut seed = Zeroizing::new([0_u8; 32]);
            OsRng.fill_bytes(seed.as_mut());
            let network = ChainNetwork::Regtest;
            let funding = FundingWallet::new(*seed, network);
            let key = funding.key(Chain::Receive, 0)?;
            let change = funding.key(Chain::Change, 0)?.address;
            let program = Commitment::new(envelope, &key.keypair().x_only_public_key().0, network)?;
            let value = program.required_value(&extra, None, 1);
            let commit = sponsor.fund(vec![TxOut {
                value: Amount::from_sat(value),
                script_pubkey: program.script_pubkey(),
            }])?;
            let point = OutPoint::new(commit.compute_txid(), 0);
            let reveal = program.reveal(&key, point, value, extra, None, &change, 1)?;
            vec![commit, reveal]
        }
    };
    for tx in transactions {
        node.require_spendable(&tx)?;
        node.publish(&tx)?;
    }
    Ok(())
}

type Secret = Zeroizing<[u8; 32]>;

struct Participants(Vec<(Secret, Secret)>);

impl Participants {
    fn new(count: usize) -> Self {
        let key = || {
            let mut seed = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(seed.as_mut());
            seed
        };
        Self((0..count).map(|_| (key(), key())).collect())
    }
    fn check<P: Protocol>(&self, index: &P::Index, paid: u64) -> Result<()> {
        for (a, b) in &self.0 {
            ensure!(P::balance(index, a)? == VALUE - paid && P::balance(index, b)? == paid);
        }
        Ok(())
    }
}

struct Run<P: Protocol> {
    mode: CarrierMode,
    node: Node,
    index: P::Index,
    miner: Address,
    sponsors: Vec<Coin>,
}

impl<P: Protocol> Run<P> {
    fn prepare(
        schedule: &Schedule,
        mode: CarrierMode,
        vault: &ScriptBuf,
        mints: &[Vec<u8>],
        params: &P,
    ) -> Result<Self> {
        let mut index = params.open(vault, schedule.first, mode)?;
        let node = Node::start()?;
        node.require_stock()?;
        let miner = funding::address(&funding::wallet()?, 0)?;
        let mut sponsors = (0..2 * schedule.count)
            .map(|_| Coin::mine(&node))
            .collect::<Result<Vec<_>>>()?;
        node.mine(COINBASE_MATURITY, &miner)?;
        for (sponsor, mint) in sponsors.drain(..schedule.count).zip(mints) {
            post(
                &node,
                sponsor,
                mode,
                mint,
                vec![TxOut {
                    value: Amount::from_sat(VALUE),
                    script_pubkey: vault.clone(),
                }],
            )?;
            node.mine(1, &miner)?;
        }
        node.mine(P::DEPTH - 1, &miner)?;
        let report = P::sync(&mut index, &node)?;
        ensure!(report.tip == Some(schedule.payment - 1) && report.accepted == schedule.count);
        Ok(Self {
            mode,
            node,
            index,
            miner,
            sponsors,
        })
    }

    fn finish(mut self, payments: &[Vec<u8>], participants: &Participants) -> Result<Vec<String>> {
        ensure!(payments.len() == self.sponsors.len());
        participants.check::<P>(&self.index, 0)?;
        for (coin, env) in self.sponsors.into_iter().zip(payments) {
            post(&self.node, coin, self.mode, env, vec![])?;
        }
        let tip = self.node.mine(1, &self.miner)?;
        let report = P::sync(&mut self.index, &self.node)?;
        ensure!(report.accepted == payments.len());
        participants.check::<P>(&self.index, PAYMENT)?;
        self.node.invalidate(tip)?;
        let rollback = P::sync(&mut self.index, &self.node)?;
        ensure!(rollback.rollback == report.tip.map(|h| h - 1));
        participants.check::<P>(&self.index, 0)?;
        self.node.reconsider(tip)?;
        P::sync(&mut self.index, &self.node)?;
        participants.check::<P>(&self.index, PAYMENT)?;
        let blocks = (1..=self.node.rpc.tip()?.height)
            .map(|height| Ok(serialize_hex(&self.node.block(height)?)))
            .collect::<Result<Vec<_>>>()?;
        self.node.stop()?;
        Ok(blocks)
    }
}

impl Pair {
    pub fn create(family: Family, count: usize) -> Result<Self> {
        match family {
            Family::Halo2 => Self::make::<halo2::Halo2>(count),
            Family::Groth16 => Self::make::<groth16::Groth16>(count),
        }
    }

    fn make<P: Protocol>(count: usize) -> Result<Self> {
        let schedule = Schedule::new(count, P::DEPTH)?;
        let vault = funding::address(&funding::wallet()?, 0)?.script_pubkey();
        let params = P::load(&vault, schedule.first)?;
        let participants = Participants::new(count);
        let mints = participants
            .0
            .iter()
            .map(|(s, _)| P::mint(s))
            .collect::<Vec<_>>();
        let prepare = |mode| Run::<P>::prepare(&schedule, mode, &vault, &mints, &params);
        let first = prepare(CarrierMode::OpReturn)?;
        let payments = participants
            .0
            .iter()
            .map(|(a, b)| params.send(&first.index, a, b, count))
            .collect::<Result<Vec<_>>>()?;
        let op_return = first.finish(&payments, &participants)?;
        let witness = prepare(CarrierMode::Witness)?.finish(&payments, &participants)?;
        Ok(Self { op_return, witness })
    }

    pub fn replay(&self, family: Family, count: usize) -> Result<[Reading; 2]> {
        match family {
            Family::Halo2 => self.check::<halo2::Halo2>(count),
            Family::Groth16 => self.check::<groth16::Groth16>(count),
        }
    }

    fn check<P: Protocol>(&self, count: usize) -> Result<[Reading; 2]> {
        let schedule = Schedule::new(count, P::DEPTH)?;
        let (data, messages) = read::<P>(&self.op_return, CarrierMode::OpReturn, &schedule)?;
        let (tap, other) = read::<P>(&self.witness, CarrierMode::Witness, &schedule)?;
        ensure!(
            messages == other,
            "carriers contain different mints or payments"
        );
        Ok([data, tap])
    }
}

fn price<P: Protocol>(
    block: &Block,
    mode: CarrierMode,
    expected: usize,
    coins: &mut HashMap<OutPoint, Amount>,
    cost: &mut Cost,
) -> Result<Vec<Vec<u8>>> {
    let width = if mode == CarrierMode::OpReturn { 1 } else { 2 };
    ensure!(block.txdata.len() == 1 + expected * width);
    let mut envelopes = Vec::new();
    for (position, tx) in block.txdata.iter().enumerate() {
        if position != 0 {
            let input = tx
                .input
                .iter()
                .map(|i| {
                    coins
                        .remove(&i.previous_output)
                        .context("missing or repeated input")
                })
                .collect::<Result<Vec<_>>>()?;
            let paid = tx.output.iter().map(|o| o.value).sum::<Amount>();
            let fee = input
                .into_iter()
                .sum::<Amount>()
                .checked_sub(paid)
                .context("negative fee")?;
            ensure!(fee.to_sat() == tx.vsize() as u64);
            cost.vbytes += tx.vsize();
            cost.miner_sats += fee.to_sat();
            if let Some(candidate) = mode.extract(tx, P::PREFIX) {
                let data = candidate?;
                ensure!(data.memo.is_none());
                cost.envelope_bytes += data.envelope.len();
                envelopes.push(data.envelope);
            }
        }
        for (vout, out) in tx.output.iter().enumerate() {
            coins.insert(
                OutPoint::new(tx.compute_txid(), vout.try_into()?),
                out.value,
            );
        }
    }
    ensure!(envelopes.len() == expected);
    envelopes.sort();
    Ok(envelopes)
}

fn read<P: Protocol>(
    blocks: &[String],
    mode: CarrierMode,
    schedule: &Schedule,
) -> Result<(Reading, Vec<Vec<u8>>)> {
    ensure!(blocks.len() == schedule.payment as usize);
    let node = Node::start()?;
    node.require_stock()?;
    let mut coins = HashMap::new();
    let mut messages = Vec::new();
    let mut vault = None;
    let mut mints = Cost::default();
    let mut payments = Cost::default();
    for (i, raw) in blocks.iter().enumerate() {
        node.submit(raw)?;
        let height = u32::try_from(i + 1)?;
        let block = node.block(height)?;
        ensure!(serialize_hex(&block) == *raw);
        let (count, cost) = if height == schedule.payment {
            (schedule.count, &mut payments)
        } else if (schedule.first..schedule.first + schedule.count as u32).contains(&height) {
            (1, &mut mints)
        } else {
            (0, &mut mints)
        };
        messages.extend(price::<P>(&block, mode, count, &mut coins, cost)?);
        if height == schedule.first {
            let tx = block.txdata.last().context("missing mint")?;
            let out = tx
                .output
                .iter()
                .find(|o| o.value.to_sat() == VALUE)
                .context("missing backing")?;
            vault = Some(out.script_pubkey.clone());
        }
    }
    let vault = vault.context("missing vault")?;
    let params = P::load(&vault, schedule.first)?;
    let mut index = params.open(&vault, schedule.first, mode)?;
    let progress = P::sync(&mut index, &node)?;
    ensure!(progress.tip == Some(schedule.payment) && progress.accepted == 2 * schedule.count);
    P::verify(&index, schedule)?;
    node.stop()?;
    Ok((
        Reading {
            family: P::FAMILY,
            carrier: mode,
            transfers: schedule.count,
            proof_bytes_each: P::PROOF,
            mints,
            payments,
        },
        messages,
    ))
}
