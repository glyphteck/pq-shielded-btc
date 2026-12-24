//! Public accounting for the fixed regtest transcript. No wallet or signer access.
use crate::{
    clearing::{Settlement, TRANSFERS, Transcript},
    ledger::{Envelope, Ledger, VerifierSchedule},
    pqsb::{Destination, LockSet, destination, verify_inputs},
    settlement::{
        EXITS, FRAGMENTS, PARTICIPANTS, Publication as Carriers, SERVICE, distribution,
        read_deposit, read_publication, read_sweep,
    },
    single::SingleVerifier,
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Block, BlockHash, OutPoint, Transaction, blockdata::constants::COINBASE_MATURITY,
    consensus::encode::serialize_hex,
};
use glyphteck_regtest::{Coin, Publication, RegtestNode};
use std::collections::{BTreeMap, HashSet};

// Fixed application software, independent of the publisher and the fixture.
pub(crate) const VERIFIER: &[u8] = include_bytes!("../fixtures/agg4.verifier");

pub(crate) fn schedule() -> Result<VerifierSchedule> {
    let mut schedule = VerifierSchedule::new();
    schedule.register_single(SingleVerifier::Sha256V2, 0, None)?;
    schedule.register_agg(PARTICIPANTS, VERIFIER.to_vec(), 0, None)?;
    Ok(schedule)
}

pub(crate) const SOURCES: usize = PARTICIPANTS + 1;
pub(crate) const BASE: u32 = COINBASE_MATURITY + SOURCES as u32;
pub(crate) const READY: u32 = BASE + SOURCES as u32 + 1;
pub(crate) const PUBLISHED: u32 = READY + FRAGMENTS as u32;
pub(crate) const SETTLED: u32 = PUBLISHED + 1;
pub(crate) const fn tip() -> u32 {
    SETTLED + EXITS as u32 + PARTICIPANTS as u32
}

/// Public results for a complete round. No wallet or private opening is needed.
#[derive(Debug)]
pub struct Receipt {
    pub tip: BlockHash,
    pub note_root: [u8; 32],
    pub commitments: u32,
    /// Confirmed bitcoin still backing the outstanding notes.
    pub backing_sats: u64,
    pub backing_outputs: usize,
    /// The complete unspent set, including funding change and collections.
    pub live_outputs: usize,
    pub live_sats: u64,
    /// All non-coinbase spends, including the cancellation and collections.
    pub spends: usize,
    pub vbytes: usize,
    /// Total miner fees for all spends. Publisher income is a separate output.
    pub miner_sats: u64,
    /// Publisher income after spending its service outputs.
    pub publisher_net_sats: u64,
    /// Only the final joint transaction pays out bitcoin.
    pub settlement: Settlement,
    /// All individual data outputs, including deposits and fragments.
    pub publications: Vec<Publication>,
}

pub(crate) struct Chain {
    funding: Vec<Coin>,
    txs: Vec<Transaction>,
    pub live: BTreeMap<Destination, Coin>,
    fees: Vec<u64>,
    pub blocks: Vec<String>,
}

impl Chain {
    pub fn read(node: &RegtestNode) -> Result<Self> {
        let blocks = (1..=node.height()?)
            .map(|h| node.block(h))
            .collect::<Result<Vec<_>>>()?;
        Self::from_blocks(blocks)
    }
    pub fn from_blocks(blocks: Vec<Block>) -> Result<Self> {
        let mut chain = Self {
            funding: vec![],
            txs: vec![],
            live: BTreeMap::new(),
            fees: vec![],
            blocks: vec![],
        };
        for (i, block) in blocks.into_iter().enumerate() {
            let h = u32::try_from(i + 1)?;
            chain.blocks.push(serialize_hex(&block));
            chain.add(h, block)?;
        }
        chain.index()?;
        Ok(chain)
    }

    fn add(&mut self, height: u32, mut block: Block) -> Result<()> {
        ensure!(
            block.txdata.len() == if height <= BASE { 1 } else { 2 },
            "unexpected transactions at {height}"
        );
        let cb = &block.txdata[0];
        ensure!(cb.is_coinbase(), "missing coinbase");
        if height <= SOURCES as u32 {
            let coin = Coin::at(cb, 0)?;
            ensure!(coin.sats() == 5_000_000_000, "wrong regtest subsidy");
            destination(&coin.output)?;
            self.funding.push(coin);
        } else {
            ensure!(
                cb.output
                    .first()
                    .is_some_and(|o| o.script_pubkey.is_op_return()),
                "miner must discard rewards"
            );
        }
        ensure!(
            cb.output
                .iter()
                .skip(1)
                .all(|o| o.script_pubkey.is_op_return()),
            "unexpected coinbase recipient"
        );
        if height > BASE {
            self.txs
                .push(block.txdata.pop().context("missing payment")?);
        }
        Ok(())
    }

    /// Resolve only confirmed outputs. The backup supplies script preimages,
    /// never a trusted list of balances, transaction ids or note openings.
    fn index(&mut self) -> Result<()> {
        let mut available = BTreeMap::<OutPoint, Coin>::new();
        let mut issued = HashSet::new();
        for coin in &self.funding {
            ensure!(
                issued.insert(destination(&coin.output)?),
                "repeated funding key"
            );
            available.insert(coin.point, coin.clone());
        }
        for tx in &self.txs {
            let sources = tx
                .input
                .iter()
                .map(|input| {
                    available
                        .remove(&input.previous_output)
                        .context("unknown or already spent coin")
                })
                .collect::<Result<Vec<_>>>()?;
            self.fees.push(verify_inputs(&sources, tx, &tx.output)?);
            for (i, output) in tx.output.iter().enumerate() {
                if output.script_pubkey.is_op_return() {
                    continue;
                }
                ensure!(
                    issued.insert(destination(output)?),
                    "one-time address used twice"
                );
                let coin = Coin::at(tx, i)?;
                available.insert(coin.point, coin);
            }
        }
        for coin in available.into_values() {
            self.live.insert(destination(&coin.output)?, coin);
        }
        Ok(())
    }

    pub fn verify_scripts(&self, remaining: &[String]) -> Result<()> {
        let mut locks = LockSet::default();
        for tx in &self.txs {
            for input in &tx.input {
                locks.check(input.witness.last().context("missing witness script")?)?;
            }
        }
        let live = &self.live;
        ensure!(
            live.len() == remaining.len(),
            "missing unspent script evidence"
        );
        for (expected, script) in live.keys().zip(remaining) {
            ensure!(
                *expected == locks.check(&hex::decode(script)?)?,
                "wrong unspent script"
            );
        }
        Ok(())
    }

    pub fn deposits(&self) -> Result<Opening> {
        ensure!(self.txs.len() > SOURCES, "incomplete deposits");
        let mut deposits = vec![];
        let mut coins = vec![];
        for (i, source) in self.funding.iter().enumerate() {
            let tx = &self.txs[i];
            let deposit = read_deposit(source, tx)?;
            let coin = Coin::at(tx, 0)?;
            if i == PARTICIPANTS {
                read_sweep(&coin, &self.txs[SOURCES])?;
            } else {
                coins.push(coin);
                deposits.push(deposit);
            }
        }
        let mut deposits = deposits.into_iter();
        let Some(Envelope::Deposit(first)) = deposits.next() else {
            bail!("missing first deposit")
        };
        let mut ledger = Ledger::open(coins[0].point, first, schedule()?)?;
        for (i, e) in deposits.enumerate() {
            ledger.apply_at(BASE + 2 + i as u32, &e)?;
        }
        Ok(Opening { ledger, coins })
    }

    /// A complete publication says what to pay. Until there is a matching
    /// joint transaction, the four inputs still belong to the funders.
    pub fn proposed(&self) -> Result<Proposal> {
        let Opening { mut ledger, coins } = self.deposits()?;
        let txs = self
            .txs
            .get((READY - BASE) as usize..(PUBLISHED - BASE) as usize)
            .context("missing proof carriers")?;
        let carriers = read_publication(&coins, txs)?;
        let transcript = Transcript::read(&carriers.parts)?;
        let payees = transcript.apply(&mut ledger, &carriers.rows)?;
        let outputs = distribution(&carriers.parts, &carriers.coins, &payees)?;
        Ok(Proposal {
            ledger,
            carriers,
            transcript,
            outputs,
        })
    }

    pub fn settled(&self) -> Result<Paid> {
        let end = (SETTLED - BASE) as usize;
        ensure!(self.txs.len() >= end, "joint settlement is still pending");
        let Proposal {
            ledger,
            carriers,
            transcript,
            outputs,
        } = self.proposed()?;
        let tx = &self.txs[end - 1];
        verify_inputs(&carriers.coins, tx, &outputs)?;
        let payouts = (0..EXITS)
            .map(|i| Coin::at(tx, i))
            .collect::<Result<Vec<_>>>()?;
        let start = (READY - BASE) as usize;
        let (envelope_bytes, proof_bytes) = transcript.size()?;
        let settlement = Settlement {
            height: SETTLED,
            transfers: TRANSFERS,
            transcript_bytes: carriers.parts.bytes().len(),
            envelope_bytes,
            proof_bytes,
            vbytes: self.txs[start..end].iter().map(Transaction::vsize).sum(),
            miner_sats: self.fees[start..end].iter().sum(),
            publisher_sats: carriers.publisher.iter().map(Coin::sats).sum(),
            payouts,
        };
        ensure!(
            settlement.publisher_sats == SERVICE * PARTICIPANTS as u64,
            "publisher amount"
        );
        Ok(Paid {
            ledger,
            settlement,
            publisher: carriers.publisher,
            transcript,
            reserves: carriers.coins,
        })
    }

    pub fn verify(&self, node: &RegtestNode, scripts: &[String]) -> Result<Receipt> {
        ensure!(self.blocks.len() == tip() as usize, "incomplete chain");
        self.verify_scripts(scripts)?;
        let Paid {
            ledger,
            settlement,
            publisher,
            reserves,
            ..
        } = self.settled()?;
        let (sweeps, fees) = self.txs[(SETTLED - BASE) as usize..].split_at(EXITS);
        for (coin, tx) in settlement.payouts.iter().zip(sweeps) {
            read_sweep(coin, tx)?;
        }
        let mut publisher_net_sats = 0;
        let mut costs = 0;
        for (coin, tx) in publisher.iter().zip(fees) {
            costs += read_sweep(coin, tx)?;
            publisher_net_sats += tx.output[0].value.to_sat();
        }
        ensure!(
            costs + publisher_net_sats == settlement.publisher_sats && publisher_net_sats > 0,
            "publisher collections"
        );
        for coin in self.live.values() {
            ensure!(node.unspent(coin)?, "missing confirmed coin");
        }
        let miner_sats = self.fees.iter().sum::<u64>();
        let funded = self.funding.iter().map(Coin::sats).sum::<u64>();
        let live_sats = self.live.values().map(Coin::sats).sum::<u64>();
        ensure!(funded == miner_sats + live_sats, "unreconciled bitcoin");
        let mut publications = Vec::new();
        for (i, tx) in self.txs.iter().enumerate() {
            if tx
                .output
                .last()
                .is_some_and(|o| o.script_pubkey.is_op_return())
            {
                let height = BASE + 1 + u32::try_from(i)?;
                publications.push(Publication::from_last_output(height, tx)?);
            }
        }
        Ok(Receipt {
            tip: node.block(tip())?.block_hash(),
            note_root: ledger.tree().root(),
            commitments: ledger.tree().len(),
            backing_sats: ledger.balance(),
            backing_outputs: reserves
                .iter()
                .filter(|c| self.live.values().any(|coin| coin.point == c.point))
                .count(),
            live_outputs: self.live.len(),
            live_sats,
            spends: self.txs.len(),
            vbytes: self.txs.iter().map(Transaction::vsize).sum(),
            miner_sats,
            publisher_net_sats,
            settlement,
            publications,
        })
    }
}

pub(crate) struct Opening {
    pub ledger: Ledger,
    pub coins: Vec<Coin>,
}
pub(crate) struct Proposal {
    pub ledger: Ledger,
    pub carriers: Carriers,
    pub transcript: Transcript,
    pub outputs: Vec<bitcoin::TxOut>,
}
pub(crate) struct Paid {
    pub ledger: Ledger,
    pub settlement: Settlement,
    pub publisher: Vec<Coin>,
    pub reserves: Vec<Coin>,
    pub transcript: Transcript,
}
