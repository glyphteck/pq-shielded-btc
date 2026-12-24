//! One public chain, two unrelated application state machines and four independent payouts.
pub use crate::chain::RATE;
use crate::{
    chain::{Locked, PROOF_FEE, metadata, mine, owner_fee, state_fee},
    p2mr,
    participant::{Account, Expected, Funding, Intent, Key},
    program::{Images, Programs},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Address, Block, BlockHash, Network, Transaction, blockdata::constants::COINBASE_MATURITY,
};
use glyphteck_binding::Hash;
use glyphteck_delivery::recovery::Store;
use glyphteck_payments::{
    Delivery,
    pool::{self, Deposit, Pool},
    split::{self, Split},
};
use glyphteck_regtest::{Coin, Engine, Publication, RegtestNode as Node};
use serde::{Deserialize, Serialize};
use std::path::Path;

const SOURCES: u32 = 5;
const FIRST: u32 = COINBASE_MATURITY + SOURCES + 1;
const PAY: u32 = FIRST + 4;
const FORWARD: u32 = PAY + 4;
const START_SPLIT: u32 = FORWARD + 1;
const ISSUE: u32 = START_SPLIT + 1;
const EXIT: u32 = ISSUE + 1;
const REDEEM: u32 = EXIT + 1;
const CASH: u32 = REDEEM + 2;
const LAST: u32 = CASH + 3;
pub(crate) const SUBSIDY: u64 = 5_000_000_000;
pub(crate) const UNIT: u64 = 1_000_000;
// The deposit includes one pool transition fee.
pub(crate) const DEPOSIT: u64 = 4 * UNIT + PROOF_FEE;
fn claim_values(total: u64) -> Result<[u64; 2]> {
    let first = 7 * UNIT;
    Ok([
        first,
        total.checked_sub(first).context("underfunded claims")?,
    ])
}
const PAYOUTS: [(u32, usize); 4] = [(PAY + 3, 1), (EXIT, 1), (REDEEM, 1), (REDEEM + 1, 0)];

/// Public blocks from a funded research round.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Round {
    blocks: Vec<String>,
}

fn block(node: &Node, height: u32) -> Result<Block> {
    let block = node.block(height)?;
    ensure!(
        block.txdata.len() == 1 + usize::from(height >= FIRST),
        "unexpected transactions at {height}"
    );
    let reward = &block.txdata[0];
    ensure!(reward.is_coinbase());
    let sources = usize::from(height <= SOURCES);
    ensure!(
        reward
            .output
            .iter()
            .skip(sources)
            .all(|out| out.script_pubkey.is_op_return()),
        "unexpected reward at {height}"
    );
    Ok(block)
}

fn source(node: &Node, height: u32) -> Result<Coin> {
    let funding = Coin::at(&block(node, height)?.txdata[0], 0)?;
    ensure!(funding.sats() == SUBSIDY);
    Ok(funding)
}

fn payment(node: &Node, height: u32) -> Result<Transaction> {
    block(node, height)?
        .txdata
        .into_iter()
        .nth(1)
        .context("missing payment")
}

pub(crate) struct Ledger {
    pub tip: Locked<Pool>,
    pub deliveries: Vec<Delivery>,
}

impl Ledger {
    pub fn opening(image: Hash, coin: &Coin, tx: &Transaction) -> Result<Self> {
        let deposit: Deposit = metadata(tx)?;
        ensure!(deposit.value == DEPOSIT);
        Ok(Self {
            tip: Locked::<Pool>::read_opening(tx, image, coin, &deposit)?,
            deliveries: vec![deposit.delivery()],
        })
    }

    pub fn start(node: &Node, height: u32, image: Hash, source: Funding) -> Result<Self> {
        let tx = source.deposit(DEPOSIT, None)?;
        let ledger = Self::opening(image, &source.coin, &tx)?;
        mine(node, &tx, height, owner_fee(&tx))?;
        Ok(ledger)
    }

    pub fn add(&mut self, node: &Node, height: u32, source: Funding) -> Result<()> {
        let tx = source.deposit(DEPOSIT, Some(&self.tip))?;
        mine(node, &tx, height, state_fee(true))?;
        let event = self.apply(&tx, Some(&source.coin))?;
        ensure!(matches!(event, pool::Event::Deposit(d) if d.value == DEPOSIT));
        Ok(())
    }

    pub fn apply(&mut self, tx: &Transaction, extra: Option<&Coin>) -> Result<pool::Event> {
        let (next, event) = self.tip.read(tx, extra)?;
        match &event {
            pool::Event::Deposit(d) => self.deliveries.push(d.delivery()),
            pool::Event::Spend { notes, .. } => self.deliveries.extend(notes.iter().cloned()),
        }
        self.tip = next.context("expected remaining pool balance")?;
        Ok(event)
    }

    fn record(&mut self, tx: &Transaction, extra: Option<&Coin>, height: u32) -> Result<()> {
        let event = self.apply(tx, extra)?;
        match event {
            pool::Event::Deposit(d) => {
                ensure!(height > FIRST && height < PAY);
                ensure!(d.value == DEPOSIT);
            }
            pool::Event::Spend {
                nullifiers, payout, ..
            } => {
                ensure!(nullifiers[0] < nullifiers[1]);
                match height {
                    EXIT => ensure!(payout.is_some_and(|p| p.sats > 0), "missing withdrawal"),
                    h if h == PAY + 3 => ensure!(payout.map(|p| p.sats) == Some(UNIT)),
                    PAY..=FORWARD => ensure!(payout.is_none(), "unexpected withdrawal"),
                    _ => anyhow::bail!("unexpected pool payment"),
                }
            }
        }
        Ok(())
    }

    fn confirmed(node: &Node, image: Hash) -> Result<Self> {
        let first = source(node, 1)?;
        let tx = payment(node, FIRST)?;
        let mut ledger = Self::opening(image, &first, &tx)?;
        let height = node.height()?;
        for h in FIRST + 1..=height.min(FORWARD) {
            let extra = if h < PAY {
                Some(source(node, h - FIRST + 1)?)
            } else {
                None
            };
            ledger.record(&payment(node, h)?, extra.as_ref(), h)?;
        }
        if height >= EXIT {
            ledger.record(&payment(node, EXIT)?, None, EXIT)?;
        }
        ensure!(node.unspent(&ledger.tip.coin)?, "missing pool backing");
        Ok(ledger)
    }

    pub fn check(&self, who: &Account, expected: Expected) -> Result<()> {
        who.check(&self.tip, &self.deliveries, expected)
    }

    fn pay(&mut self, node: &Node, h: u32, payer: &Account, intent: Intent) -> Result<Transaction> {
        let tx = payer.spend(&self.tip, &self.deliveries, intent)?;
        mine(node, &tx, h, PROOF_FEE)?;
        self.record(&tx, None, h)?;
        Ok(tx)
    }
}

fn confirmed_issue(node: &Node, image: Hash) -> Result<(Locked<Split>, [Delivery; 2])> {
    let tx = payment(node, START_SPLIT)?;
    let owner = metadata::<Hash>(&tx)?;
    let ready = Locked::<Split>::read_opening(&tx, image, &source(node, SOURCES)?, &owner)?;
    let (claims, event) = ready.read(&payment(node, ISSUE)?, None)?;
    let split::Event::Issue(pair) = event else {
        anyhow::bail!("expected two issued claims")
    };
    Ok((claims.context("missing claim funding")?, pair))
}

/// Assign one fixed funding address per named device. Restarting a round
/// imports the same mature coinbases before replaying any signed payments.
pub(crate) fn fund(store: &Store, count: u32) -> Result<(Node, Vec<Account>, Vec<Funding>)> {
    let mut owners = Vec::new();
    let mut keys = Vec::new();
    let mut addresses = Vec::new();
    for i in 1..=count {
        let owner = Account::new(store, &format!("source-{i}"))?;
        let key = owner.funding()?;
        addresses.push(Address::from_script(
            &key.output(SUBSIDY).script_pubkey,
            Network::Regtest,
        )?);
        keys.push(key);
        owners.push(owner);
    }
    let node = Node::matured(Engine::Proof, store, &addresses)?;
    let mut coins = Vec::new();
    for (i, key) in keys.into_iter().enumerate() {
        let coin = Coin::at(&node.block(u32::try_from(i + 1)?)?.txdata[0], 0)?;
        ensure!(coin.output == key.output(SUBSIDY));
        coins.push(Funding { key, coin });
    }
    Ok((node, owners, coins))
}

fn pay(apps: &Programs, store: &Store) -> Result<Vec<String>> {
    let (node, mut owners, mut coins) = fund(store, SOURCES)?;
    let split = coins.pop().context("fifth coin")?;
    let sender = owners.pop().context("split wallet")?;
    let mut coins = coins.into_iter();
    let first = coins.next().context("opening coin")?;
    let mut ledger = Ledger::start(&node, FIRST, apps.pool.id(), first)?;
    for (i, funding) in coins.enumerate() {
        ledger.add(&node, FIRST + 1 + i as u32, funding)?;
    }
    let pair = Account::new(store, "pair")?;
    let cold = Account::new(store, "recipient")?;
    for (i, recipient) in [&pair, &pair, &cold, &owners[0]].into_iter().enumerate() {
        let owner = &owners[i];
        ledger.check(owner, Expected::Deposit(DEPOSIT))?;
        ledger.pay(
            &node,
            PAY + i as u32,
            owner,
            Intent::Pay {
                to: recipient.invoice()?,
                withdrawal: (i == 3).then_some(UNIT),
            },
        )?;
        ledger.check(owner, Expected::Notes(1))?;
    }
    ledger.check(&owners[0], Expected::Notes(2))?;
    ledger.check(&pair, Expected::Notes(2))?;
    ledger.pay(
        &node,
        FORWARD,
        &pair,
        Intent::Pay {
            to: cold.invoice()?,
            withdrawal: None,
        },
    )?;
    ledger.check(&pair, Expected::Notes(1))?;

    let claims = [
        Account::new(store, "claim-one")?,
        Account::new(store, "claim-two")?,
    ];
    let owner = sender.invoice()?.owner;
    let opening = split.split()?;
    let ready = Locked::<Split>::read_opening(&opening, apps.split.id(), &split.coin, &owner)?;
    mine(&node, &opening, START_SPLIT, owner_fee(&opening))?;
    let amounts = claim_values(
        ready
            .coin
            .sats()
            .checked_sub(PROOF_FEE)
            .context("issuance fee")?,
    )?;
    let issue = sender.issue(
        &ready,
        [
            (claims[0].invoice()?, amounts[0]),
            (claims[1].invoice()?, amounts[1]),
        ],
    )?;
    mine(&node, &issue, ISSUE, PROOF_FEE)?;
    let blocks = node.blocks(ISSUE)?;
    node.stop()?;
    Ok(blocks)
}

pub(crate) fn payout_key(owner: &Account, tx: &Transaction) -> Result<Key> {
    let witness = &tx.input.last().context("missing spend")?.witness;
    ensure!(witness.len() == 4);
    let event: pool::Event = borsh::from_slice(&witness[2])?;
    let pool::Event::Spend {
        nullifiers,
        payout: Some(p),
        ..
    } = event
    else {
        anyhow::bail!("missing pool payout")
    };
    let key = owner.payout(*nullifiers.first().context("missing nullifier")?)?;
    ensure!(key.root() == p.root);
    Ok(key)
}

fn recover(node: &Node, apps: &Programs, store: &Store) -> Result<Vec<Key>> {
    let cold = Account::resume(store, "recipient")?;
    let claims = [
        Account::resume(store, "claim-one")?,
        Account::resume(store, "claim-two")?,
    ];
    let sender = Account::resume(store, "source-4")?;
    let first_payout = payout_key(&sender, &payment(node, PAY + 3)?)?;
    node.check_rollback(PAY + 2, |short| {
        let ledger = Ledger::confirmed(short, apps.pool.id())?;
        ledger.check(&cold, Expected::Notes(0))?;
        Ok(())
    })?;
    let mut ledger = Ledger::confirmed(node, apps.pool.id())?;
    ledger.check(&cold, Expected::Notes(2))?;
    println!("new wallet process restored two receipts from its device record and public blocks");
    let exit = ledger.pay(node, EXIT, &cold, Intent::Close)?;
    let second_payout = payout_key(&cold, &exit)?;
    ledger.check(&cold, Expected::Notes(0))?;
    let mut keys = vec![first_payout, second_payout];

    let (issued, deliveries) = confirmed_issue(node, apps.split.id())?;
    let amounts = claim_values(issued.coin.sats())?;
    let mut current = Some(issued);
    // Redeem the second claim first. Each recipient receives only the confirmed state
    // and its own backup. The issuer and the other claimant supply no authorization.
    for (offset, i) in [1, 0].into_iter().enumerate() {
        let active = current.take().context("missing claim")?;
        ensure!(node.unspent(&active.coin)?);
        let tx = claims[i].claim(&active, &deliveries)?;
        mine(node, &tx, REDEEM + offset as u32, PROOF_FEE)?;
        let (next, event) = active.read(&tx, None)?;
        let split::Event::Redeem { commitment, payout } = event else {
            anyhow::bail!("expected claim")
        };
        ensure!(commitment == deliveries[i].commitment && payout.sats == amounts[i] - PROOF_FEE);
        let key = claims[i].payout(commitment)?;
        ensure!(key.root() == payout.root);
        current = next;
        keys.push(key);
    }
    ensure!(current.is_none(), "uncollected claim");
    Ok(keys)
}

pub fn create(store: &Store) -> Result<Round> {
    let apps = Programs::pinned()?;
    // All payment wallets have exited before the new node imports the chain.
    let blocks = pay(&apps, store)?;
    let node = Node::import(Engine::Proof, &blocks)?;
    let keys = recover(&node, &apps, store)?;
    ensure!(keys.len() == PAYOUTS.len());
    let mut collections = Vec::new();
    for (key, (height, index)) in keys.into_iter().zip(PAYOUTS) {
        let coin = Coin::at(&payment(&node, height)?, index)?;
        collections.push(Funding { key, coin });
    }
    for (i, tx) in Funding::collect(collections)?.iter().enumerate() {
        mine(&node, tx, CASH + i as u32, owner_fee(tx))?;
    }
    let blocks = node.blocks(LAST)?;
    node.stop()?;
    Ok(Round { blocks })
}

fn check_claims(node: &Node, image: Hash) -> Result<()> {
    let (issued, deliveries) = confirmed_issue(node, image)?;
    let amounts = claim_values(issued.coin.sats())?;
    let mut current = Some(issued);
    for (offset, i) in [1, 0].into_iter().enumerate() {
        let tx = payment(node, REDEEM + offset as u32)?;
        let (next, event) = current.context("early close")?.read(&tx, None)?;
        let split::Event::Redeem { commitment, payout } = event else {
            anyhow::bail!("missing redemption")
        };
        ensure!(commitment == deliveries[i].commitment && payout.sats == amounts[i] - PROOF_FEE);
        current = next;
    }
    ensure!(current.is_none());
    Ok(())
}

/// Measurements from confirmed transactions, including the actual fees paid.
#[derive(Default)]
pub struct Costs {
    pub vbytes: u64,
    /// Miner fees in sats.
    pub fees: u64,
    pub proofs: usize,
    /// Bytes in proof witness elements alone.
    pub bytes: usize,
    pub signatures: usize,
}

impl Costs {
    fn record(&mut self, tx: &Transaction, fee: u64, previous: &[bitcoin::TxOut]) {
        self.vbytes += tx.vsize() as u64;
        self.fees += fee;
        for (input, coin) in tx.input.iter().zip(previous) {
            if glyphteck_binding::is_proof(coin.script_pubkey.as_bytes()) {
                self.proofs += 1;
                self.bytes += input.witness[3].len();
            } else {
                self.signatures += 1;
            }
        }
    }
}

/// Public results from replaying both payment programs on the research node.
pub struct Receipt {
    pub tip: BlockHash,
    pub blocks: usize,
    /// Number of confirmed transactions excluding coinbases.
    pub spends: usize,
    /// Pool and split opening data in chain order. Later events use witnesses.
    pub publications: Vec<Publication>,
    pub pool_image: Hash,
    pub split_image: Hash,
    pub backing_sats: u64,
    pub change_sats: u64,
    pub collected_sats: u64,
    pub live_outputs: usize,
    /// Sum of every group below, including both programs.
    pub all: Costs,
    pub deposits: Costs,
    /// The four initial pool payments.
    pub four: Costs,
    pub forward: Costs,
    /// The second recipient spends two recovered notes.
    pub withdrawal: Costs,
    pub collections: Costs,
    pub split: Costs,
}

impl Round {
    /// Load a public JSON file, bounded to 16 MiB. Validation happens in [`Self::replay`].
    pub fn read(path: impl AsRef<Path>) -> Result<Self> {
        glyphteck_regtest::round::read(path.as_ref())
    }

    /// Raw block hex in height order, starting immediately after genesis.
    pub fn blocks(&self) -> &[String] {
        &self.blocks
    }

    /// Import the history into a fresh research node and reconcile both programs,
    /// owner spends, fees and final unspent outputs before returning the receipt.
    pub fn replay(&self) -> Result<Receipt> {
        use std::collections::{BTreeMap, HashSet};
        ensure!(self.blocks.len() == LAST as usize);
        let images = Images::pinned()?;
        let node = Node::import(Engine::Proof, &self.blocks)?;
        ensure!(node.blocks(LAST)? == self.blocks, "unexpected branch");
        let tip = block(&node, LAST)?.block_hash();
        let ledger = Ledger::confirmed(&node, images.pool)?;
        check_claims(&node, images.split)?;
        let mut coins = BTreeMap::new();
        let mut programs = HashSet::new();
        for height in 1..FIRST {
            let block = block(&node, height)?;
            if height <= SOURCES {
                let input = Coin::at(&block.txdata[0], 0)?;
                ensure!(
                    programs.insert(input.output.script_pubkey.clone()),
                    "repeated source"
                );
                ensure!(input.sats() == SUBSIDY && coins.insert(input.point, input).is_none());
            }
        }
        let mut all = Costs::default();
        let mut deposits = Costs::default();
        let mut collections = Costs::default();
        let mut four = Costs::default();
        let mut forward = Costs::default();
        let mut withdrawal = Costs::default();
        let mut split = Costs::default();
        let mut publications = Vec::new();
        let mut spends = 0;
        let mut cash = 0;
        let mut change = 0;
        for h in FIRST..=LAST {
            let tx = payment(&node, h)?;
            let mut previous = Vec::new();
            let mut total = 0u64;
            for input in &tx.input {
                let prev = coins
                    .remove(&input.previous_output)
                    .context("untracked input")?;
                total = total.checked_add(prev.sats()).context("funding total")?;
                previous.push(prev.output);
            }
            let mut fee = total;
            for (i, output) in tx.output.iter().enumerate() {
                fee = fee
                    .checked_sub(output.value.to_sat())
                    .context("outputs exceed backing")?;
                if output.script_pubkey.is_op_return() {
                    ensure!(matches!(h, FIRST | START_SPLIT) && i + 1 == tx.output.len());
                    publications.push(Publication::from_last_output(h, &tx)?);
                } else {
                    let coin = Coin::at(&tx, i)?;
                    ensure!(coins.insert(coin.point, coin).is_none());
                }
            }
            let expected = if h == FIRST || h == START_SPLIT || h >= CASH {
                owner_fee(&tx)
            } else {
                state_fee(h < PAY)
            };
            ensure!(
                fee == expected && fee >= RATE * tx.vsize() as u64,
                "fee at block {h}"
            );
            if h < PAY {
                let returned = Coin::at(&tx, 1)?;
                ensure!(returned.sats() + DEPOSIT + fee == SUBSIDY);
                ensure!(programs.insert(returned.output.script_pubkey.clone()));
                change += returned.sats();
            }
            if h >= CASH {
                let (height, index) = PAYOUTS[(h - CASH) as usize];
                let prev = Coin::at(&payment(&node, height)?, index)?;
                ensure!(
                    tx.input.len() == 1
                        && tx.input[0].previous_output == prev.point
                        && tx.output.len() == 1
                );
                p2mr::verify_owner(&tx, &previous)?;
                ensure!(bdk_wallet::p2mr::is_p2mr(&tx.output[0].script_pubkey));
                ensure!(programs.insert(prev.output.script_pubkey));
                ensure!(programs.insert(tx.output[0].script_pubkey.clone()));
                cash += tx.output[0].value.to_sat();
            }
            all.record(&tx, fee, &previous);
            spends += 1;
            let group = match h {
                FIRST..PAY => &mut deposits,
                PAY..FORWARD => &mut four,
                FORWARD => &mut forward,
                EXIT => &mut withdrawal,
                CASH..=LAST => &mut collections,
                START_SPLIT | ISSUE | REDEEM..CASH => &mut split,
                _ => anyhow::bail!("unexpected payment at height {h}"),
            };
            group.record(&tx, fee, &previous);
        }
        for coin in coins.values() {
            ensure!(node.unspent(coin)?, "missing final output");
        }
        let backing = ledger.tip.coin.sats();
        ensure!(coins.len() == 9 && coins.get(&ledger.tip.coin.point) == Some(&ledger.tip.coin));
        ensure!(change + deposits.fees + 4 * DEPOSIT == 4 * SUBSIDY);
        let exit = Coin::at(&payment(&node, EXIT)?, 1)?.sats();
        ensure!(backing + UNIT + exit + four.fees + forward.fees + withdrawal.fees == 4 * DEPOSIT);
        ensure!(backing + cash + change + all.fees == SOURCES as u64 * SUBSIDY);
        ensure!(all.signatures == 9 && all.proofs == 12);
        ensure!(deposits.signatures == 4 && deposits.proofs == 3 && four.proofs == 4);
        ensure!(forward.proofs == 1 && withdrawal.proofs == 1);
        ensure!(split.signatures == 1 && split.proofs == 3 && collections.signatures == 4);
        ensure!(publications.len() == 2, "expected both program openings");
        node.stop()?;
        Ok(Receipt {
            tip,
            blocks: self.blocks.len(),
            spends,
            publications,
            pool_image: images.pool,
            split_image: images.split,
            backing_sats: backing,
            change_sats: change,
            collected_sats: cash,
            live_outputs: coins.len(),
            all,
            deposits,
            four,
            forward,
            withdrawal,
            collections,
            split,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Run every funded signature through the wallet's current implementation
    // and the independent implementation in the signet wallet library.
    fn check_signature(tx: &Transaction, spent: &[bitcoin::TxOut]) -> Result<()> {
        use bdk_wallet::shrincs::scheme;
        p2mr::verify_owner(tx, spent)?;
        let witness = &tx.input[0].witness;
        let leaf = bitcoin::Script::from_bytes(&witness[1]);
        let digest = p2mr::message(tx, spent, p2mr::leaf_hash(leaf))?;
        let pk = scheme::PublicKey::from_slice(&witness[1][1..49])?;
        ensure!(
            scheme::verify(&digest, &witness[0], p2mr::CONTEXT, &pk),
            "independent verification failed"
        );
        Ok(())
    }

    #[test]
    fn both_programs_share_one_chain_and_only_their_expected_funding() -> Result<()> {
        let round: Round =
            serde_json::from_slice(include_bytes!("../fixtures/funded-regtest.json"))?;
        let images = Images::pinned()?;
        let tx = |h: u32| -> Result<Transaction> {
            let raw = hex::decode(&round.blocks[h as usize - 1])?;
            let block: Block = bitcoin::consensus::deserialize(&raw)?;
            Ok(block.txdata[usize::from(h >= FIRST)].clone())
        };
        for (first, steps, image) in [
            (
                FIRST,
                (FIRST + 1..=FORWARD).chain([EXIT]).collect::<Vec<_>>(),
                images.pool,
            ),
            (START_SPLIT, vec![ISSUE, REDEEM, REDEEM + 1], images.split),
        ] {
            let mut prev = tx(first)?;
            let origin = Coin::at(&tx(if first == FIRST { 1 } else { SOURCES })?, 0)?;
            assert_eq!(prev.input.len(), 1);
            assert_eq!(prev.input[0].previous_output, origin.point);
            check_signature(&prev, &[origin.output])?;
            assert_eq!(prev.vsize() as u64 * RATE, owner_fee(&prev));
            assert!(glyphteck_binding::is_proof(
                prev.output[0].script_pubkey.as_bytes()
            ));
            if first == FIRST {
                assert_eq!(prev.output[0].value.to_sat(), DEPOSIT);
                assert_eq!(
                    prev.output[1].value.to_sat(),
                    SUBSIDY - DEPOSIT - owner_fee(&prev)
                );
                assert!(bdk_wallet::p2mr::is_p2mr(&prev.output[1].script_pubkey));
            }
            for h in steps {
                let spend = tx(h)?;
                let deposit = h < PAY;
                assert_eq!(spend.input.len(), 1 + usize::from(deposit));
                let source = &spend.input[usize::from(deposit)];
                assert_eq!(source.previous_output, Coin::at(&prev, 0)?.point);
                let witness = &source.witness;
                assert_eq!(witness.len(), 4);
                assert_eq!(&witness[0], &image);
                let state: Hash = witness[1].try_into()?;
                assert_eq!(
                    prev.output[0].script_pubkey.as_bytes(),
                    glyphteck_binding::lock(image, state)
                );
                if deposit {
                    let extra = Coin::at(&tx(h - FIRST + 1)?, 0)?;
                    assert_eq!(spend.input[0].previous_output, extra.point);
                    check_signature(&spend, &[extra.output, prev.output[0].clone()])?;
                    assert_eq!(
                        spend.output[0].value.to_sat(),
                        prev.output[0].value.to_sat() + DEPOSIT
                    );
                    assert!(bdk_wallet::p2mr::is_p2mr(&spend.output[1].script_pubkey));
                    assert_eq!(
                        spend.output[1].value.to_sat(),
                        SUBSIDY - DEPOSIT - state_fee(true)
                    );
                }
                if h == PAY + 3 {
                    // Sixteen million principal sats, less the first public withdrawal.
                    assert_eq!(spend.output[0].value.to_sat(), 15 * UNIT);
                    assert_eq!(spend.output[1].value.to_sat(), UNIT);
                }
                assert!(spend.weight().to_wu() <= 400_000);
                let total = prev.output[0].value.to_sat() + if deposit { SUBSIDY } else { 0 };
                let paid: u64 = spend.output.iter().map(|o| o.value.to_sat()).sum();
                assert_eq!(total - paid, state_fee(deposit));
                assert!(state_fee(deposit) >= RATE * spend.vsize() as u64);
                prev = spend;
            }
        }
        for (i, (height, output)) in PAYOUTS.into_iter().enumerate() {
            let from = Coin::at(&tx(height)?, output)?;
            let spend = tx(CASH + i as u32)?;
            assert_eq!(spend.input.len(), 1);
            assert_eq!(spend.input[0].previous_output, from.point);
            check_signature(&spend, std::slice::from_ref(&from.output))?;
            assert_eq!(spend.output.len(), 1);
            assert!(bdk_wallet::p2mr::is_p2mr(&spend.output[0].script_pubkey));
            assert_eq!(
                spend.output[0].value.to_sat() + owner_fee(&spend),
                from.sats()
            );
            assert_eq!(spend.vsize() as u64 * RATE, owner_fee(&spend));
        }
        Ok(())
    }
}
