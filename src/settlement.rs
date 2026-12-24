//! Fixed-size publication and one joint distribution on stock Bitcoin regtest.
//! Each payer keeps its principal under its own key until the final transaction.
use crate::{
    ledger::{Envelope, Ledger, hash_domain},
    pqsb::{Destination, Key, RATE, destination, fee, fee_share, pay, verify_payment},
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, consensus::serialize, script::PushBytesBuf};
use glyphteck_regtest::{Coin, read_data};
use std::collections::HashSet;

#[cfg(test)]
mod private_payments;

pub(crate) const PARTICIPANTS: usize = 4;
pub(crate) const EXITS: usize = 6;
pub(crate) const PRINCIPAL: u64 = 4_500_000;
pub(crate) const DENOMINATION: u64 = 3_000_000;
pub(crate) const SERVICE: u64 = 5_000;
pub(crate) const PARTS: usize = 4;
pub(crate) const FRAGMENTS: usize = PARTICIPANTS * PARTS;
const FRAGMENT_BYTES: usize = 98_000;
pub(crate) const CAPACITY: usize = FRAGMENTS * FRAGMENT_BYTES;
const _: () = assert!(PRINCIPAL * PARTICIPANTS as u64 == DENOMINATION * EXITS as u64);

// The deposit envelope begins with 0. Fragment and distribution records use 1 and 2.
const TAG: &[u8; 4] = b"gsn1";
const HEADER: usize = TAG.len() + 2 + 32;

fn data(payload: Vec<u8>) -> Result<TxOut> {
    Ok(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::new_op_return(PushBytesBuf::try_from(payload)?),
    })
}

fn withdrawals(payees: &[Destination], digest: &[u8; 32]) -> Result<Vec<TxOut>> {
    let mut outputs: Vec<_> = payees.iter().map(|p| pay(*p, DENOMINATION)).collect();
    outputs.push(data([TAG.as_slice(), &[2], digest].concat())?);
    Ok(outputs)
}

/// The note represents only the principal. The deposit coin also funds its
/// owner's share of the joint transaction, four carriers and the publisher.
struct Quote {
    source: u64,
    reserve: u64,
    transit: [u64; PARTS - 1],
}

fn quote() -> Result<Quote> {
    let joint = withdrawals(&[[0; 32]; EXITS], &[0; 32])?;
    let reserve = PRINCIPAL + fee_share(PARTICIPANTS, &joint);
    // After the first carrier every spend has one P2WSH output and one data output.
    // Work backwards from the exact service amount to price each transit coin.
    let mut outputs = vec![
        pay([0; 32], SERVICE),
        data(vec![0; HEADER + FRAGMENT_BYTES])?,
    ];
    let onward = fee(&outputs);
    let transit = std::array::from_fn(|i| SERVICE + (PARTS - 1 - i) as u64 * onward);
    outputs.insert(0, pay([0; 32], reserve));
    let source = reserve + transit[0] + fee(&outputs);
    Ok(Quote {
        source,
        reserve,
        transit,
    })
}

/// The size of a P2WSH change output is independent of its value.
fn funded(
    input: u64,
    mut fixed: Vec<TxOut>,
    change: Destination,
    payload: Option<Vec<u8>>,
) -> Result<Vec<TxOut>> {
    let pos = fixed.len();
    fixed.push(pay(change, 0));
    if let Some(bytes) = payload {
        fixed.push(data(bytes)?);
    }
    let mut remaining = input
        .checked_sub(fee(&fixed))
        .context("insufficient miner fee")?;
    for out in &fixed {
        remaining = remaining
            .checked_sub(out.value.to_sat())
            .context("insufficient principal")?;
    }
    fixed[pos].value = Amount::from_sat(remaining);
    ensure!(
        fixed[pos].value >= fixed[pos].script_pubkey.minimal_non_dust(),
        "change below dust"
    );
    Ok(fixed)
}

pub(crate) fn sweep(coin: &Coin, to: Destination) -> Result<Vec<TxOut>> {
    funded(coin.sats(), Vec::new(), to, None)
}

pub(crate) fn deposit(
    coin: &Coin,
    note: &Envelope,
    to: Destination,
    change: Destination,
) -> Result<Vec<TxOut>> {
    let Envelope::Deposit(body) = note else {
        bail!("expected a deposit")
    };
    ensure!(body.sats == PRINCIPAL, "wrong deposit principal");
    let payload = [TAG.as_slice(), &note.encode()?].concat();
    funded(
        coin.sats(),
        vec![pay(to, quote()?.source)],
        change,
        Some(payload),
    )
}

fn target(tx: &Transaction, n: usize) -> Result<Destination> {
    destination(tx.output.get(n).context("missing payment")?)
}

pub(crate) fn read_deposit(coin: &Coin, tx: &Transaction) -> Result<Envelope> {
    let note = Envelope::decode(read_data(tx)?.strip_prefix(TAG).context("deposit tag")?)?;
    let outputs = deposit(coin, &note, target(tx, 0)?, target(tx, 1)?)?;
    verify_payment(coin, tx, &outputs)?;
    Ok(note)
}

pub(crate) fn read_sweep(coin: &Coin, tx: &Transaction) -> Result<u64> {
    verify_payment(coin, tx, &sweep(coin, target(tx, 0)?)?)
}

/// Every carrier identifies its position and the digest of the entire padded transcript.
pub(crate) struct Partitions {
    bytes: Vec<u8>,
    digest: [u8; 32],
}

impl Partitions {
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        ensure!(bytes.len() == CAPACITY, "wrong transcript length");
        let digest = hash_domain(b"transcript", &[&bytes]);
        Ok(Self { bytes, digest })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn part(&self, index: usize) -> Vec<u8> {
        let start = index * FRAGMENT_BYTES;
        [
            TAG.as_slice(),
            &[1, index as u8],
            &self.digest,
            &self.bytes[start..start + FRAGMENT_BYTES],
        ]
        .concat()
    }

    fn read(txs: &[Transaction]) -> Result<Self> {
        ensure!(txs.len() == FRAGMENTS, "incomplete publication");
        let mut bytes = Vec::with_capacity(CAPACITY);
        for tx in txs {
            let payload = read_data(tx)?;
            ensure!(
                payload.len() == HEADER + FRAGMENT_BYTES,
                "wrong fragment length"
            );
            bytes.extend_from_slice(&payload[HEADER..]);
        }
        // Replay compares each complete output against the reconstructed header and bytes.
        Self::new(bytes)
    }
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Row {
    pub source: Coin,
    pub reserve: Destination,
    pub transit: [Destination; PARTS - 1],
    pub service: Destination,
}

impl Row {
    /// Use the same output plan for authorization and verification. Only the
    /// first spend creates a reserve, shifting its transit output to index one.
    fn outputs(
        &self,
        quote: &Quote,
        parts: &Partitions,
        index: usize,
        n: usize,
    ) -> Result<Vec<TxOut>> {
        let mut outputs = Vec::new();
        if n == 0 {
            outputs.push(pay(self.reserve, quote.reserve));
        }
        if n == PARTS - 1 {
            outputs.push(pay(self.service, SERVICE));
        } else {
            outputs.push(pay(self.transit[n], quote.transit[n]));
        }
        outputs.push(data(parts.part(index * PARTS + n))?);
        Ok(outputs)
    }

    pub fn sign(
        &self,
        parts: &Partitions,
        index: usize,
        owner: Key,
        transit: Vec<Key>,
    ) -> Result<Vec<Transaction>> {
        let quote = quote()?;
        ensure!(
            index < PARTICIPANTS && self.source.sats() == quote.source,
            "wrong publication row"
        );
        ensure!(
            transit.iter().map(Key::address).eq(self.transit),
            "wrong transit keys"
        );
        let mut coin = self.source.clone();
        let mut txs = Vec::with_capacity(PARTS);
        for (n, key) in std::iter::once(owner).chain(transit).enumerate() {
            eprintln!("signing fragment {} of {FRAGMENTS}", index * PARTS + n + 1);
            let tx = key.sign(&coin, self.outputs(&quote, parts, index, n)?)?;
            coin = Coin::at(&tx, usize::from(n == 0))?;
            txs.push(tx);
        }
        Ok(txs)
    }
}

fn check_rows(rows: &[Row], quote: &Quote) -> Result<()> {
    ensure!(
        rows.len() == PARTICIPANTS
            && rows
                .windows(2)
                .all(|r| r[0].source.point < r[1].source.point),
        "expected four distinct deposits in outpoint order"
    );
    let mut destinations = HashSet::new();
    for row in rows {
        ensure!(row.source.sats() == quote.source, "wrong payment source");
        for dest in [destination(&row.source.output)?, row.reserve]
            .into_iter()
            .chain(row.transit)
            .chain([row.service])
        {
            ensure!(destinations.insert(dest), "reused funding destination");
        }
    }
    Ok(())
}

/// Bind the privately authorized transfers to the exact deposits, quote and
/// publication scripts. The withdrawals are determined by the terminal proofs.
pub(crate) fn bind(ledger: &mut Ledger, rows: &[Row]) -> Result<()> {
    let quote = quote()?;
    check_rows(rows, &quote)?;
    let mut plan = TAG.to_vec();
    for value in [
        RATE,
        PRINCIPAL,
        DENOMINATION,
        SERVICE,
        quote.source,
        quote.reserve,
        PARTS as u64,
        FRAGMENT_BYTES as u64,
    ] {
        plan.extend(value.to_le_bytes());
    }
    for row in rows {
        plan.extend(serialize(&row.source.point));
        plan.extend(serialize(&row.source.output));
        plan.extend(row.reserve);
        for dest in row.transit {
            plan.extend(dest);
        }
        plan.extend(row.service);
    }
    ledger.bind_payments(&plan);
    Ok(())
}

/// Each signer commits to all six payments and the reserve roster in publication
/// order. The joint transaction reader checks the actual inputs against that roster.
pub(crate) fn distribution(
    parts: &Partitions,
    coins: &[Coin],
    payees: &[Destination],
) -> Result<Vec<TxOut>> {
    ensure!(
        payees.len() == EXITS && payees.windows(2).all(|p| p[0] < p[1]),
        "expected six distinct withdrawals in script order"
    );
    ensure!(coins.len() == PARTICIPANTS, "incomplete funding roster");
    let quote = quote()?;
    let mut inputs = HashSet::new();
    let mut roster = Vec::new();
    for coin in coins {
        ensure!(
            inputs.insert(coin.point) && coin.sats() == quote.reserve,
            "wrong reserve coin"
        );
        ensure!(
            payees.binary_search(&destination(&coin.output)?).is_err(),
            "reused reserve key"
        );
        roster.extend(serialize(&coin.point));
        roster.extend(serialize(&coin.output));
    }
    let digest = hash_domain(b"distribution", &[&parts.digest, &roster]);
    withdrawals(payees, &digest)
}

/// All four verified publication chains, before the joint spend.
pub(crate) struct Publication {
    pub rows: Vec<Row>,
    pub parts: Partitions,
    pub coins: Vec<Coin>,
    pub publisher: Vec<Coin>,
}

pub(crate) fn read_publication(sources: &[Coin], txs: &[Transaction]) -> Result<Publication> {
    ensure!(
        sources.len() == PARTICIPANTS,
        "expected four active deposits"
    );
    let parts = Partitions::read(txs)?;
    let quote = quote()?;
    let mut rows = Vec::with_capacity(PARTICIPANTS);
    let mut coins = Vec::with_capacity(PARTICIPANTS);
    let mut publisher = Vec::with_capacity(PARTICIPANTS);
    for (index, group) in txs.as_chunks::<PARTS>().0.iter().enumerate() {
        let point = group[0]
            .input
            .first()
            .context("empty publication")?
            .previous_output;
        let source = sources
            .iter()
            .find(|coin| coin.point == point)
            .context("unrecognized deposit")?;
        let row = Row {
            source: source.clone(),
            reserve: target(&group[0], 0)?,
            transit: [
                target(&group[0], 1)?,
                target(&group[1], 0)?,
                target(&group[2], 0)?,
            ],
            service: target(&group[3], 0)?,
        };
        let mut coin = source.clone();
        for (n, tx) in group.iter().enumerate() {
            verify_payment(&coin, tx, &row.outputs(&quote, &parts, index, n)?)?;
            coin = Coin::at(tx, usize::from(n == 0))?;
        }
        coins.push(Coin::at(&group[0], 0)?);
        publisher.push(coin);
        rows.push(row);
    }
    check_rows(&rows, &quote)?;
    Ok(Publication {
        rows,
        parts,
        coins,
        publisher,
    })
}
