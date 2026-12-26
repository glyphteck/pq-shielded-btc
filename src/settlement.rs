//! Fixed-size publication and one joint distribution on stock Bitcoin regtest.
//! Each payer keeps its principal under its own key until the final transaction.
use crate::{
    ledger::{Envelope, Ledger, Payout, hash_domain},
    plan::Terms,
    pqsb::{Destination, Key, RATE, destination, fee, fee_share, pay, verify_payment},
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, consensus::serialize, script::PushBytesBuf};
use glyphteck_regtest::{Coin, read_data};
use std::collections::HashSet;

#[cfg(test)]
#[path = "../tests/rounds/private_payments.rs"]
mod private_payments;

pub(crate) const SERVICE: u64 = 5_000;
pub(crate) const FRAGMENT_BYTES: usize = 98_000;

// The deposit envelope begins with 0. Fragment and distribution records use 1 and 2.
const TAG: &[u8; 4] = b"gsn1";
const HEADER: usize = TAG.len() + 2 + 32;

fn data(payload: Vec<u8>) -> Result<TxOut> {
    Ok(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::new_op_return(PushBytesBuf::try_from(payload)?),
    })
}

pub(crate) fn is_distribution(tx: &Transaction) -> bool {
    read_data(tx)
        .is_ok_and(|p| p.len() == TAG.len() + 1 + 32 && p.starts_with(TAG) && p[TAG.len()] == 2)
}

fn withdrawals(payees: &[Payout], digest: &[u8; 32]) -> Result<Vec<TxOut>> {
    let mut outputs: Vec<_> = payees.iter().map(|p| pay(p.recipient, p.sats)).collect();
    outputs.push(data([TAG.as_slice(), &[2], digest].concat())?);
    Ok(outputs)
}

/// The fee quote depends on the number of inputs, outputs and publication
/// fragments. Each wallet adds its own principal to the same fee budget.
struct Quote {
    share: u64,
    publication: u64,
    transit: Vec<u64>,
}

impl Quote {
    fn new(terms: Terms) -> Result<Self> {
        let joint = withdrawals(
            &vec![
                Payout {
                    sats: 0,
                    recipient: [0; 32]
                };
                terms.exits
            ],
            &[0; 32],
        )?;
        let share = fee_share(terms.funders, &joint);
        let mut outputs = vec![
            pay([0; 32], SERVICE),
            data(vec![0; HEADER + FRAGMENT_BYTES])?,
        ];
        let onward = fee(&outputs);
        let transit = (1..terms.parts)
            .rev()
            .map(|i| SERVICE + i as u64 * onward)
            .collect::<Vec<_>>();
        outputs.insert(0, pay([0; 32], 0));
        let publication = transit.first().copied().unwrap_or(SERVICE) + fee(&outputs);
        Ok(Self {
            share,
            publication,
            transit,
        })
    }

    fn source(&self, principal: u64) -> Result<u64> {
        ensure!(principal > 0, "empty deposit");
        principal
            .checked_add(self.share + self.publication)
            .context("funding overflow")
    }

    fn reserve(&self, source: &Coin) -> Result<u64> {
        let sats = source
            .sats()
            .checked_sub(self.publication)
            .context("unfunded publication")?;
        ensure!(sats > self.share, "missing principal");
        Ok(sats)
    }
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

/// All deposits have the same output sizes and fee schedule. Check the
/// largest one against its regtest funding coin before creating any wallets.
pub(crate) fn check_funding(terms: Terms, sats: u64) -> Result<()> {
    use crate::{
        ledger::DepositBody,
        memo::{MEMO_BYTES, Memo},
        plan::SUBSIDY,
    };
    let coin = Coin {
        point: bitcoin::OutPoint::null(),
        output: pay([0; 32], SUBSIDY),
    };
    let note = Envelope::Deposit(DepositBody {
        sats,
        hidden: [0; 32],
        memo: Memo(Box::new([0; MEMO_BYTES])),
    });
    deposit(terms, &coin, &note, [0; 32], [0; 32])
        .context("deposit and publication fees exceed available funding")?;
    Ok(())
}

pub(crate) fn check_collection(sats: u64) -> Result<()> {
    funded(sats, Vec::new(), [0; 32], None).context("withdrawal too small to collect")?;
    Ok(())
}

pub(crate) fn sweep(coin: &Coin, to: Destination) -> Result<Vec<TxOut>> {
    funded(coin.sats(), Vec::new(), to, None)
}

pub(crate) fn deposit(
    terms: Terms,
    coin: &Coin,
    note: &Envelope,
    to: Destination,
    change: Destination,
) -> Result<Vec<TxOut>> {
    let Envelope::Deposit(body) = note else {
        bail!("expected a deposit")
    };
    let source = Quote::new(terms)?.source(body.sats)?;
    let payload = [TAG.as_slice(), &note.encode()?].concat();
    funded(coin.sats(), vec![pay(to, source)], change, Some(payload))
}

fn target(tx: &Transaction, n: usize) -> Result<Destination> {
    destination(tx.output.get(n).context("missing payment")?)
}

pub(crate) fn read_deposit(terms: Terms, coin: &Coin, tx: &Transaction) -> Result<Envelope> {
    let note = Envelope::decode(read_data(tx)?.strip_prefix(TAG).context("deposit tag")?)?;
    let outputs = deposit(terms, coin, &note, target(tx, 0)?, target(tx, 1)?)?;
    verify_payment(coin, tx, &outputs)?;
    Ok(note)
}

pub(crate) fn read_sweep(coin: &Coin, tx: &Transaction) -> Result<u64> {
    verify_payment(coin, tx, &sweep(coin, target(tx, 0)?)?)
}

/// Every carrier identifies its position and the digest of the entire padded transcript.
pub(crate) struct Partitions {
    pub terms: Terms,
    bytes: Vec<u8>,
    digest: [u8; 32],
}

impl Partitions {
    pub fn new(terms: Terms, bytes: Vec<u8>) -> Result<Self> {
        ensure!(bytes.len() == terms.capacity(), "wrong transcript length");
        let digest = hash_domain(b"transcript", &[&bytes]);
        Ok(Self {
            terms,
            bytes,
            digest,
        })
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

    fn read(terms: Terms, txs: &[Transaction]) -> Result<Self> {
        ensure!(txs.len() == terms.fragments(), "incomplete publication");
        let mut bytes = Vec::with_capacity(terms.capacity());
        for tx in txs {
            let payload = read_data(tx)?;
            ensure!(
                payload.len() == HEADER + FRAGMENT_BYTES,
                "wrong fragment length"
            );
            bytes.extend_from_slice(&payload[HEADER..]);
        }
        // Replay compares each complete output against the reconstructed header and bytes.
        Self::new(terms, bytes)
    }
}

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Row {
    pub source: Coin,
    pub reserve: Destination,
    pub transit: Vec<Destination>,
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
            outputs.push(pay(self.reserve, quote.reserve(&self.source)?));
        }
        if n + 1 == parts.terms.parts {
            outputs.push(pay(self.service, SERVICE));
        } else {
            outputs.push(pay(self.transit[n], quote.transit[n]));
        }
        outputs.push(data(parts.part(index * parts.terms.parts + n))?);
        Ok(outputs)
    }

    pub fn sign(
        &self,
        parts: &Partitions,
        index: usize,
        owner: Key,
        transit: Vec<Key>,
    ) -> Result<Vec<Transaction>> {
        let terms = parts.terms;
        let quote = Quote::new(terms)?;
        ensure!(
            index < terms.funders && self.transit.len() + 1 == terms.parts,
            "wrong publication row"
        );
        ensure!(
            transit
                .iter()
                .map(Key::address)
                .eq(self.transit.iter().copied()),
            "wrong transit keys"
        );
        let mut coin = self.source.clone();
        let mut txs = Vec::with_capacity(terms.parts);
        for (n, key) in std::iter::once(owner).chain(transit).enumerate() {
            eprintln!(
                "signing fragment {} of {}",
                index * terms.parts + n + 1,
                terms.fragments()
            );
            let tx = key.sign(&coin, self.outputs(&quote, parts, index, n)?)?;
            coin = Coin::at(&tx, usize::from(n == 0))?;
            txs.push(tx);
        }
        Ok(txs)
    }
}

fn check_rows(terms: Terms, rows: &[Row], quote: &Quote) -> Result<()> {
    ensure!(
        rows.len() == terms.funders
            && rows
                .windows(2)
                .all(|r| r[0].source.point < r[1].source.point),
        "expected distinct deposits in outpoint order"
    );
    let mut destinations = HashSet::new();
    for row in rows {
        quote.reserve(&row.source)?;
        ensure!(
            row.transit.len() == quote.transit.len(),
            "incorrect publication chain length"
        );
        for dest in [destination(&row.source.output)?, row.reserve]
            .into_iter()
            .chain(row.transit.iter().copied())
            .chain([row.service])
        {
            ensure!(destinations.insert(dest), "reused funding destination");
        }
    }
    Ok(())
}

/// Bind the privately authorized transfers to the exact deposits, quote and
/// publication scripts. The withdrawals are determined by the terminal proofs.
pub(crate) fn bind(terms: Terms, ledger: &mut Ledger, rows: &[Row]) -> Result<()> {
    let quote = Quote::new(terms)?;
    check_rows(terms, rows, &quote)?;
    let total = rows.iter().try_fold(0u64, |sum, row| {
        sum.checked_add(quote.reserve(&row.source)? - quote.share)
            .context("principal overflow")
    })?;
    ensure!(
        total == ledger.balance() && ledger.notes().len() == terms.funders,
        "funding does not match notes"
    );
    // The header records whole-sat shares. The rows commit to exact funding
    // amounts and each terminal proof specifies its actual bitcoin payout.
    let principal = total / terms.funders as u64;
    let mut plan = TAG.to_vec();
    for value in [
        RATE,
        principal,
        total / terms.exits as u64,
        SERVICE,
        quote.source(principal)?,
        principal + quote.share,
        terms.parts as u64,
        FRAGMENT_BYTES as u64,
    ] {
        plan.extend(value.to_le_bytes());
    }
    for row in rows {
        plan.extend(serialize(&row.source.point));
        plan.extend(serialize(&row.source.output));
        plan.extend(row.reserve);
        for dest in &row.transit {
            plan.extend(dest);
        }
        plan.extend(row.service);
    }
    ledger.bind_payments(&plan);
    Ok(())
}

/// Each signer commits to all payments and the reserve roster in publication
/// order. The joint transaction reader checks the actual inputs against that roster.
pub(crate) fn distribution(
    parts: &Partitions,
    coins: &[Coin],
    payees: &[Payout],
) -> Result<Vec<TxOut>> {
    let terms = parts.terms;
    ensure!(
        payees.len() == terms.exits && payees.windows(2).all(|p| p[0].recipient < p[1].recipient),
        "expected distinct withdrawals in script order"
    );
    ensure!(coins.len() == terms.funders, "incomplete funding roster");
    let quote = Quote::new(terms)?;
    let mut principal = 0u64;
    let mut inputs = HashSet::new();
    let mut roster = Vec::new();
    for coin in coins {
        ensure!(
            inputs.insert(coin.point) && coin.sats() > quote.share,
            "wrong reserve coin"
        );
        ensure!(
            payees
                .binary_search_by_key(&destination(&coin.output)?, |p| p.recipient)
                .is_err(),
            "reused reserve key"
        );
        principal = principal
            .checked_add(coin.sats() - quote.share)
            .context("reserve overflow")?;
        roster.extend(serialize(&coin.point));
        roster.extend(serialize(&coin.output));
    }
    for payout in payees {
        principal = principal
            .checked_sub(payout.sats)
            .context("unfunded payout")?;
        ensure!(payout.sats > 0, "empty payout");
    }
    ensure!(principal == 0, "incomplete distribution");
    let digest = hash_domain(b"distribution", &[&parts.digest, &roster]);
    withdrawals(payees, &digest)
}

/// All verified publication chains, before the joint spend.
pub(crate) struct Publication {
    pub rows: Vec<Row>,
    pub parts: Partitions,
    pub coins: Vec<Coin>,
    pub publisher: Vec<Coin>,
}

pub(crate) fn read_publication(
    terms: Terms,
    sources: &[Coin],
    txs: &[Transaction],
) -> Result<Publication> {
    ensure!(
        sources.len() == terms.funders,
        "expected all active deposits"
    );
    let parts = Partitions::read(terms, txs)?;
    let quote = Quote::new(terms)?;
    let mut rows = Vec::with_capacity(terms.funders);
    let mut coins = Vec::with_capacity(terms.funders);
    let mut publisher = Vec::with_capacity(terms.funders);
    for (index, group) in txs.chunks_exact(terms.parts).enumerate() {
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
            transit: group[..terms.parts - 1]
                .iter()
                .enumerate()
                .map(|(i, tx)| target(tx, usize::from(i == 0)))
                .collect::<Result<_>>()?,
            service: target(&group[terms.parts - 1], usize::from(terms.parts == 1))?,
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
    check_rows(terms, &rows, &quote)?;
    Ok(Publication {
        rows,
        parts,
        coins,
        publisher,
    })
}
