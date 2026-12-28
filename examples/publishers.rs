//! Three independent fee sponsors on two disconnected stock regtest histories.
//! The sponsors attest only to 41-byte data anchors. The synthetic credits
//! have no Bitcoin backing. Clients need the agreed list and the archives.
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{
    Network, OutPoint, Transaction, blockdata::constants::COINBASE_MATURITY,
    consensus::encode::serialize_hex,
};
use pq_shielded_btc::{
    PaymentWindow,
    availability::Availability,
    index::{Checkpoint, Index},
    ledger::{Envelope, Ledger},
    ordering::{Archive, PaymentBook, Position, Submission},
    regtest::{Coin, Engine, RegtestNode as Node, round},
    trial::Sponsor,
    verifier_schedule,
    wallet::Wallet,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

const MODE: Availability = Availability::Commitment;
const FIRST: [usize; 3] = [0, 1, 2];
const SECOND: [usize; 3] = [1, 2, 0];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    credits: Vec<String>,
    archives: Vec<String>,
    funding: Vec<String>,
    original: Vec<String>,
    replacement: Vec<String>,
}

fn initial(credits: &[String]) -> Result<PaymentBook> {
    let [a, b] = credits else {
        bail!("expected two synthetic credits")
    };
    let Envelope::Deposit(a) = Envelope::decode(&hex::decode(a)?)? else {
        bail!("first deposit")
    };
    let b = Envelope::decode(&hex::decode(b)?)?;
    ensure!(matches!(&b, Envelope::Deposit(_)));
    let mut ledger = Ledger::open(OutPoint::null(), a, verifier_schedule()?)?;
    ledger.apply_at(1, &b)?;
    Ok(PaymentBook::new(
        ledger,
        Position {
            height: 1,
            index: 1,
        },
        2,
    ))
}

fn extension(
    node: Node,
    transactions: &[(Transaction, u64)],
    order: [usize; 3],
) -> Result<Vec<String>> {
    let mut blocks = vec![];
    for slot in order {
        let (tx, fee) = &transactions[slot];
        let next = node.height()? + 1;
        node.broadcast_and_mine(tx, next, *fee)?;
        blocks.push(serialize_hex(&node.block(next)?));
    }
    node.stop()?;
    Ok(blocks)
}

impl Run {
    fn create() -> Result<Self> {
        let [a, b, c, d] = std::array::from_fn(|_| Wallet::new());
        let credits = [(&a, 90_000), (&b, 80_000)]
            .into_iter()
            .map(|(owner, value)| {
                Ok(hex::encode(
                    Envelope::Deposit(owner.deposit(value)?).encode()?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let book = initial(&credits)?;
        let make = |payer: &Wallet, x, y| -> Result<_> {
            let payment = payer.pay(
                book.ledger(),
                &[(c.delivery(None), x), (d.delivery(None), y)],
            )?;
            MODE.publish(&PaymentWindow::new(vec![payment])?)
        };
        let parts = [make(&a, 40_000, 50_000)?, make(&b, 50_000, 30_000)?];
        let node = Node::start(Engine::Stock)?;
        let sponsors = FIRST.map(|_| Sponsor::generate());
        let change = FIRST.map(|_| Sponsor::generate());
        for s in &sponsors {
            node.mine(1, &s.address())?;
        }
        node.mine_empty(COINBASE_MATURITY)?;
        let funding = node.blocks(node.height()?)?;
        // Two honest, disjoint sends and a third publisher repeating A.
        let mut txs = vec![];
        for (i, sponsor) in sponsors.into_iter().enumerate() {
            let coin = Coin::at(&node.block(u32::try_from(i + 1)?)?.txdata[0], 0)?;
            txs.push(sponsor.post(&coin, &parts[i % 2].on_chain, change[i].destination())?);
        }
        let original = extension(node, &txs, FIRST)?;
        let replacement = extension(Node::import(Engine::Stock, &funding)?, &txs, SECOND)?;
        let run = Self {
            credits,
            archives: parts.iter().map(|p| hex::encode(&p.archive)).collect(),
            funding,
            original,
            replacement,
        };
        for ledger in run.replay()? {
            ensure!(c.scan(&ledger)?.balance()? == 90_000 && d.scan(&ledger)?.balance()? == 80_000);
        }
        Ok(run)
    }

    fn replay(&self) -> Result<[Ledger; 2]> {
        ensure!(self.funding.len() == COINBASE_MATURITY as usize + 3);
        ensure!(
            self.archives.len() == 2 && self.original.len() == 3 && self.replacement.len() == 3
        );
        let mut shards = vec![];
        for archive in &self.archives {
            let bytes = hex::decode(archive)?;
            let window = PaymentWindow::decode(&bytes)?;
            ensure!(window.len() == 1);
            shards.push(MODE.publish(&window)?.shards()?);
        }
        let height = u32::try_from(self.funding.len())?;
        let last: bitcoin::Block = bitcoin::consensus::deserialize(&hex::decode(
            self.funding.last().context("missing funding")?,
        )?)?;
        let start = Checkpoint {
            height,
            hash: last.block_hash(),
        };
        let mut index = Index::new(Network::Regtest, start, [])?;
        let mut ids = Vec::new();
        let mut ledgers = vec![];
        let mut displaced = None;
        for (order, suffix) in [(FIRST, &self.original), (SECOND, &self.replacement)] {
            let initial_chain = Node::import(Engine::Stock, &self.funding)?;
            ensure!(initial_chain.block(height)?.block_hash() == start.hash);
            let mut size = 0;
            for (&slot, raw) in order.iter().zip(suffix) {
                initial_chain.submit_block(raw)?;
                let block = initial_chain.block(initial_chain.height()?)?;
                ensure!(serialize_hex(&block) == *raw && block.txdata.len() == 2);
                let tx = &block.txdata[1];
                ensure!(tx.input.len() == 1 && tx.output.len() == 2);
                let source =
                    Coin::at(&initial_chain.block(u32::try_from(slot + 1)?)?.txdata[0], 0)?;
                ensure!(tx.input[0].previous_output == source.point);
                let fee = source
                    .sats()
                    .checked_sub(tx.output[0].value.to_sat())
                    .context("bad change")?;
                ensure!((2 * tx.vsize() as u64..=2 * tx.vsize() as u64 + 2).contains(&fee));
                size += tx.vsize();
                index.append(&block)?;
                if order == FIRST {
                    ids.push(tx.compute_txid());
                } else {
                    ensure!(tx.compute_txid() == ids[slot]);
                }
            }
            let tip = Checkpoint {
                height: initial_chain.height()?,
                hash: initial_chain.block(initial_chain.height()?)?.block_hash(),
            };
            if let Some(old) = displaced {
                ensure!(index.verify(Network::Regtest, old).is_err());
            }
            let parents = ids.iter().map(|&id| (id, MODE)).collect::<Vec<_>>();
            let receipt = index.publications(Network::Regtest, tip, &parents)?;
            let view = receipt.verify(Network::Regtest, tip)?;
            let mut requests = [2, 0, 1].map(|slot| Submission {
                parent: ids[slot],
                availability: MODE,
                archive: Archive::Shards(&shards[slot % 2][0], &shards[slot % 2][2]),
            });
            let run = |items: &[Submission<'_>]| initial(&self.credits)?.follow(&view, items);
            let (book, outcomes) = run(&requests)?;
            ensure!(outcomes.len() == 3);
            for (i, item) in outcomes.iter().enumerate() {
                ensure!(
                    item.parent == ids[order[i]] && item.position.height == height + i as u32 + 1
                );
                if i < 2 {
                    ensure!(matches!(item.outcome.as_ref(), Ok(1)));
                } else {
                    ensure!(item.outcome.is_err());
                }
            }
            ensure!(book.ledger().spent_count() == 2 && book.ledger().balance() == 170_000);
            ensure!(book.tip() == outcomes[1].position);
            let old = requests[0];
            requests[0] = requests[1];
            ensure!(run(&requests).is_err());
            requests[0] = old;
            requests[1].archive = Archive::Bytes(&[]);
            ensure!(run(&requests).is_err());
            println!(
                "{}   order {order:?}   accepted 2   rejected 1   {size} vB including duplicate",
                tip.hash
            );
            ledgers.push(book.into_ledger());
            displaced = Some(tip);
            initial_chain.stop()?;
            index.rewind(start)?;
        }
        ensure!(ledgers[0].tree().root() != ledgers[1].tree().root());
        ledgers
            .try_into()
            .map_err(|_| anyhow::anyhow!("missing branch"))
    }
}

fn main() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [command, file] = args.as_slice() else {
        bail!("expected create|replay <recording.json>")
    };
    let path = Path::new(file);
    match command.as_str() {
        "create" => {
            ensure!(!path.try_exists()?, "choose an unused output file");
            round::save(path, &Run::create()?)
        }
        "replay" => {
            round::read::<Run>(path)?.replay()?;
            Ok(())
        }
        _ => bail!("expected create or replay"),
    }
}
