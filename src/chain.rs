//! Public accounting for a regtest round. No wallet or signer access.
use crate::{
    agg::{Pin, Root, Shape},
    clearing::{Settlement, Transcript},
    ledger::{Envelope, Ledger, VerifierSchedule},
    plan::{SUBSIDY, Terms},
    pqsb::{Destination, LockSet, Purpose, destination, verify_inputs},
    settlement::{
        Publication as Carriers, SERVICE, distribution, read_deposit, read_publication, read_sweep,
    },
    single::SingleVerifier,
    statement,
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Block, BlockHash, OutPoint, Transaction,
    consensus::{deserialize, encode::serialize_hex},
};
use glyphteck_regtest::{Coin, Publication, RegtestNode};
use std::collections::{BTreeMap, HashSet};

// Generated once with the offline verifier compiler. No publisher or fixture
// supplies a verifier or gets to select the expected statement.
type Pins = BTreeMap<(Shape, usize), Vec<u8>>;

fn load_pins(bytes: &[u8]) -> Result<Pins> {
    let mut pins = Pins::new();
    for pin in serde_json::from_slice::<Vec<Pin>>(bytes)? {
        let verifier = hex::decode(pin.verifier)?;
        ensure!(
            statement::width(pin.width)? == pin.width && !verifier.is_empty(),
            "invalid verifier pin"
        );
        ensure!(
            pins.insert((pin.shape, pin.width), verifier).is_none(),
            "duplicate verifier pin"
        );
    }
    ensure!(
        pins.len() == Shape::ALL.len() * statement::MAX_LEAVES.ilog2() as usize,
        "incomplete verifier registry"
    );
    Ok(pins)
}

fn pins(root: Root) -> Result<&'static Pins> {
    static BALANCED: std::sync::LazyLock<Result<Pins>> =
        std::sync::LazyLock::new(|| load_pins(include_bytes!("../fixtures/verifiers.json")));
    static COMPACT: std::sync::LazyLock<Result<Pins>> = std::sync::LazyLock::new(|| {
        load_pins(include_bytes!("../fixtures/compact-verifiers.json"))
    });
    let pins = match root {
        Root::Balanced => &BALANCED,
        Root::Compact | Root::Dense => &COMPACT,
    };
    pins.as_ref()
        .map_err(|error| anyhow::anyhow!("verifier registry: {error}"))
}

pub(crate) fn verifier(root: Root, shape: Shape, count: usize) -> Result<&'static [u8]> {
    pins(root)?
        .get(&(shape, statement::width(count)?))
        .map(Vec::as_slice)
        .context("unknown recursive verifier")
}

/// Wallet verifier schedule with independently compiled, built-in registry entries.
pub fn schedule() -> Result<VerifierSchedule> {
    let mut schedule = VerifierSchedule::new();
    schedule.register_single(SingleVerifier::Sha256V2, 0, None)?;
    for root in [Root::Balanced, Root::Compact, Root::Dense] {
        for (&(shape, width), bytes) in pins(root)? {
            schedule.register_agg(root, shape, width, bytes.clone(), 0, None)?;
        }
    }
    Ok(schedule)
}

/// Public results for a complete round. No wallet or private opening is needed.
#[derive(Debug, PartialEq, Eq)]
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
    pub terms: Terms,
    tip: BlockHash,
    funding: Vec<Coin>,
    txs: Vec<Transaction>,
    pub live: BTreeMap<Destination, Coin>,
    fees: Vec<u64>,
    pub blocks: Vec<String>,
}

impl Chain {
    pub fn decode(blocks: &[String]) -> Result<Vec<Block>> {
        blocks
            .iter()
            .map(|b| Ok(deserialize(&hex::decode(b)?)?))
            .collect()
    }

    pub fn confirmed(blocks: &[String]) -> Result<Self> {
        let raw = Self::decode(blocks)?;
        let terms = Terms::from_blocks(&raw)?;
        Self::from_blocks(raw, terms)
    }

    pub fn read(node: &RegtestNode, terms: Terms) -> Result<Self> {
        let selected = node.tip()?;
        ensure!(selected.0 <= terms.max_height(), "excess blocks");
        let blocks = (1..=selected.0)
            .map(|h| node.block(h))
            .collect::<Result<Vec<_>>>()?;
        let chain = Self::from_blocks(blocks, terms)?;
        ensure!(
            chain.tip == selected.1 && node.tip()? == selected,
            "chain changed during recovery"
        );
        Ok(chain)
    }
    pub fn from_blocks(blocks: Vec<Block>, terms: Terms) -> Result<Self> {
        ensure!(blocks.len() <= terms.max_height() as usize, "excess blocks");
        let mut chain = Self {
            terms,
            tip: bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                .block_hash(),
            funding: vec![],
            txs: vec![],
            live: BTreeMap::new(),
            fees: vec![],
            blocks: vec![],
        };
        for (i, block) in blocks.into_iter().enumerate() {
            let h = u32::try_from(i + 1)?;
            ensure!(
                block.header.prev_blockhash == chain.tip
                    && block.check_merkle_root()
                    && block.check_witness_commitment(),
                "inconsistent regtest block at {h}"
            );
            chain.tip = block.block_hash();
            chain.blocks.push(serialize_hex(&block));
            chain.add(h, block)?;
        }
        chain.index()?;
        Ok(chain)
    }

    fn add(&mut self, height: u32, block: Block) -> Result<()> {
        let (cb, spends) = block.txdata.split_first().context("empty block")?;
        let valid = if height <= self.terms.base() {
            spends.is_empty()
        } else if height <= self.terms.settled() {
            spends.len() == 1
        } else {
            !spends.is_empty()
                && self.txs.len() + spends.len()
                    <= self.terms.scheduled_spends() + self.terms.collections()
        };
        ensure!(valid, "unexpected transactions at {height}");
        ensure!(cb.is_coinbase(), "missing coinbase");
        if height <= self.terms.sources() as u32 {
            let coin = Coin::at(cb, 0)?;
            ensure!(coin.sats() == SUBSIDY, "wrong regtest subsidy");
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
        self.txs.extend(block.txdata.into_iter().skip(1));
        Ok(())
    }

    // Only the prefix identifies transactions by height. After settlement
    // the input outpoint identifies the source of each independent spend.
    fn scheduled_height(&self, index: usize) -> Option<u32> {
        (index < self.terms.scheduled_spends()).then(|| self.terms.base() + 1 + index as u32)
    }

    /// Resolve only confirmed outputs. The backup supplies script preimages,
    /// never a trusted list of balances, transaction ids or note openings.
    fn index(&mut self) -> Result<()> {
        let mut available = BTreeMap::<OutPoint, Coin>::new();
        let mut issued = HashSet::new();
        for coin in &self.funding {
            ensure!(
                issued.insert(coin.output.script_pubkey.clone()),
                "repeated funding key"
            );
            available.insert(coin.point, coin.clone());
        }
        for (index, tx) in self.txs.iter().enumerate() {
            let sources = tx
                .input
                .iter()
                .map(|input| {
                    available
                        .remove(&input.previous_output)
                        .context("unknown or already spent coin")
                })
                .collect::<Result<Vec<_>>>()?;
            let height = self.scheduled_height(index);
            let cost = if let Some(fragment) = height.and_then(|h| self.terms.reveal_at(h)) {
                crate::witness::verify_reveal(tx, &sources, fragment, self.terms)?
            } else {
                let purpose = if height == Some(self.terms.settled()) {
                    Purpose::Joint
                } else {
                    Purpose::Individual
                };
                verify_inputs(&sources, tx, &tx.output, purpose)?
            };
            self.fees.push(cost);
            for (i, output) in tx.output.iter().enumerate() {
                if output.script_pubkey.is_op_return() {
                    continue;
                }
                let reward = height.is_some_and(|h| {
                    h > self.terms.ready() && h <= self.terms.ready() + self.terms.funders as u32
                }) && i >= self.terms.layout.first();
                if reward {
                    ensure!(
                        self.terms.layout.matches(&output.script_pubkey),
                        "wrong reward program"
                    );
                } else {
                    destination(output)?;
                }
                ensure!(
                    issued.insert(output.script_pubkey.clone()),
                    "one-time address used twice"
                );
                let coin = Coin::at(tx, i)?;
                available.insert(coin.point, coin);
            }
        }
        for coin in available.into_values() {
            // A prefix can still contain unclaimed rewards. No taproot key
            // ever represents a wallet in this experiment.
            if coin.output.script_pubkey.is_p2tr() {
                ensure!(
                    self.blocks.len() < self.terms.published() as usize,
                    "unclaimed reward"
                );
                continue;
            }
            self.live.insert(destination(&coin.output)?, coin);
        }
        Ok(())
    }

    pub fn verify_scripts(&self, remaining: &[String]) -> Result<()> {
        let mut locks = LockSet::default();
        for (index, tx) in self.txs.iter().enumerate() {
            // Data rewards have already been checked against their committed
            // scripts in index(). They are never signing keys.
            if self
                .scheduled_height(index)
                .and_then(|h| self.terms.reveal_at(h))
                .is_some()
            {
                continue;
            }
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
        ensure!(
            self.blocks.len() >= self.terms.ready() as usize,
            "incomplete deposits"
        );
        let mut deposits = vec![];
        let mut coins = vec![];
        for (i, source) in self.funding.iter().enumerate() {
            let tx = &self.txs[i];
            let deposit = read_deposit(self.terms, source, tx)?;
            let coin = Coin::at(tx, 0)?;
            if i >= self.terms.funders {
                read_sweep(
                    &coin,
                    &self.txs[self.terms.sources() + i - self.terms.funders],
                )?;
            } else {
                coins.push(coin);
                deposits.push(deposit);
            }
        }
        Opening::from_deposits(self.terms, coins, deposits)
    }

    /// Signed publications already in the selected chain, in dependency order.
    /// A holder may restore a missing suffix only while settlement is pending.
    pub fn publication_prefix(&self) -> Result<&[Transaction]> {
        let terms = self.terms;
        ensure!(
            (terms.ready()..=terms.published()).contains(&(self.blocks.len() as u32)),
            "expected funded, unsettled round"
        );
        Ok(&self.txs[(terms.ready() - terms.base()) as usize..])
    }

    /// Recover the public funding graph. Wallets may reuse their proof check
    /// only for an exact match of the deposit history, rows and transcript.
    pub fn publication(&self) -> Result<(Ledger, Carriers)> {
        let Opening { ledger, coins } = self.deposits()?;
        let txs = self
            .txs
            .get(
                (self.terms.ready() - self.terms.base()) as usize
                    ..(self.terms.published() - self.terms.base()) as usize,
            )
            .context("missing proof carriers")?;
        Ok((ledger, read_publication(self.terms, &coins, txs)?))
    }

    /// Only a matching joint transaction can turn this proposal into payouts.
    pub fn proposed(&self) -> Result<Proposal> {
        let (mut ledger, carriers) = self.publication()?;
        let transcript = Transcript::read(&carriers.parts)?;
        let payees = transcript.apply(self.terms, &mut ledger, &carriers.rows)?;
        let outputs = distribution(&carriers.parts, &carriers.coins, &payees)?;
        Ok(Proposal {
            ledger,
            carriers,
            transcript,
            outputs,
        })
    }

    pub fn settled(&self) -> Result<Paid> {
        let end = self.terms.scheduled_spends();
        ensure!(self.txs.len() >= end, "joint settlement is still pending");
        let Proposal {
            ledger,
            carriers,
            transcript,
            outputs,
        } = self.proposed()?;
        let tx = &self.txs[end - 1];
        verify_inputs(&carriers.coins, tx, &outputs, Purpose::Joint)?;
        let payouts = (0..self.terms.exits)
            .map(|i| Coin::at(tx, i))
            .collect::<Result<Vec<_>>>()?;
        let start = (self.terms.ready() - self.terms.base()) as usize;
        let (envelope_bytes, proof_bytes) = transcript.size()?;
        let settlement = Settlement {
            height: self.terms.settled(),
            transfers: transcript.transfers(),
            groups: crate::visibility::PublicGroups::measure(&ledger, &transcript)?,
            transcript_bytes: carriers.parts.bytes().len(),
            envelope_bytes,
            proof_bytes,
            vbytes: self.txs[start..end].iter().map(Transaction::vsize).sum(),
            miner_sats: self.fees[start..end].iter().sum(),
            publisher_sats: carriers.publisher.iter().map(Coin::sats).sum(),
            payouts,
        };
        ensure!(
            settlement.publisher_sats == SERVICE * self.terms.service_outputs() as u64,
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

    pub fn verify(&self, node: &RegtestNode, scripts: &[String]) -> Result<(Receipt, Ledger)> {
        let (height, tip) = node.tip()?;
        ensure!(
            height as usize == self.blocks.len()
                && self.txs.len() == self.terms.scheduled_spends() + self.terms.collections(),
            "incomplete chain"
        );
        ensure!(tip == self.tip, "recording does not match selected tip");
        self.verify_scripts(scripts)?;
        let Paid {
            ledger,
            settlement,
            publisher,
            reserves,
            ..
        } = self.settled()?;
        let publisher_net_sats = check_collections(
            &self.txs[self.terms.scheduled_spends()..],
            &settlement.payouts,
            &publisher,
        )?;
        for coin in self.live.values() {
            ensure!(node.unspent_at(coin, tip)?, "missing confirmed coin");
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
                let height = self.scheduled_height(i).context("unexpected publication")?;
                publications.push(Publication::from_last_output(height, tx)?);
            }
        }
        ensure!(
            node.tip()? == (height, tip),
            "chain changed during verification"
        );
        let receipt = Receipt {
            tip,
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
        };
        Ok((receipt, ledger))
    }
}

/// Reconcile the complete set of independent spends by outpoint. A
/// miner can put them in any order, in one block or in several.
fn check_collections(txs: &[Transaction], payouts: &[Coin], publisher: &[Coin]) -> Result<u64> {
    let mut remaining = BTreeMap::new();
    for (coins, service) in [(payouts, false), (publisher, true)] {
        for coin in coins {
            ensure!(
                remaining.insert(coin.point, (coin, service)).is_none(),
                "duplicate source"
            );
        }
    }
    let mut net = 0u64;
    for tx in txs {
        let [input] = tx.input.as_slice() else {
            bail!("expected an independent collection")
        };
        let (coin, service) = remaining
            .remove(&input.previous_output)
            .context("unknown or repeated collection")?;
        let cost = read_sweep(coin, tx)?;
        if service {
            let amount = tx.output[0].value.to_sat();
            ensure!(
                amount > 0 && cost.checked_add(amount) == Some(coin.sats()),
                "publisher collection"
            );
            net = net
                .checked_add(amount)
                .context("publisher amount overflow")?;
        }
    }
    ensure!(remaining.is_empty(), "missing collection");
    Ok(net)
}

#[cfg(test)]
#[path = "../tests/rounds/collections.rs"]
mod collection_tests;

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

impl Opening {
    /// Funding order is the position in the authenticated chain. Publication
    /// order is instead canonical by outpoint. Both are checked independently.
    pub(crate) fn from_deposits(
        terms: Terms,
        coins: Vec<Coin>,
        deposits: Vec<Envelope>,
    ) -> Result<Self> {
        ensure!(
            coins.len() == terms.funders && deposits.len() == coins.len(),
            "incomplete funding"
        );
        let mut deposits = deposits.into_iter();
        let Some(Envelope::Deposit(first)) = deposits.next() else {
            bail!("missing first deposit")
        };
        let mut ledger = Ledger::open(coins[0].point, first, schedule()?)?;
        for (i, e) in deposits.enumerate() {
            ensure!(matches!(e, Envelope::Deposit(_)), "expected a deposit");
            ledger.apply_at(terms.base() + 2 + i as u32, &e)?;
        }
        Ok(Self { ledger, coins })
    }
}
