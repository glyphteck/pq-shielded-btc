//! Fixed-size publication and one joint distribution on stock Bitcoin regtest.
//! Each payer keeps its principal under its own key until the final transaction.
use crate::{
    ledger::{Envelope, Ledger, Payout, hash_domain},
    plan::Terms,
    pqsb::{Destination, Key, RATE, destination, fee, fee_share, pay, verify_payment},
    witness::WitnessPlan,
};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, consensus::serialize, script::PushBytesBuf};
pub(crate) use glyphteck_invoice::collection_fee;
use glyphteck_regtest::{Coin, read_data};
use std::collections::HashSet;

#[cfg(test)]
#[path = "../tests/rounds/private_payments.rs"]
mod private_payments;

pub(crate) const SERVICE: u64 = 5_000;

// Deposits begin with the envelope kind. A settlement marker commits to
// the complete padded transcript recovered from the parent outputs.
const TAG: &[u8; 4] = b"gsn2";

pub(crate) fn data(payload: Vec<u8>) -> Result<TxOut> {
    Ok(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::new_op_return(PushBytesBuf::try_from(payload)?),
    })
}

pub(crate) fn marked(tx: &Transaction) -> bool {
    read_data(tx).is_ok_and(|bytes| bytes.starts_with(TAG))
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
        Ok(Self {
            share,
            publication: terms.layout.cost()?,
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
pub(crate) fn funded(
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
pub(crate) fn check_funding(
    terms: Terms,
    sats: u64,
    kind: crate::ledger::DepositKind,
) -> Result<u64> {
    use crate::{
        ledger::{DepositBody, DepositKind, DepositMemo},
        memo::{Memo, NoteSize},
        plan::SUBSIDY,
    };
    let coin = Coin {
        point: bitcoin::OutPoint::null(),
        output: pay([0; 32], SUBSIDY),
    };
    let note = Envelope::Deposit(DepositBody {
        sats,
        hidden: [0; 32],
        memo: match kind {
            DepositKind::Encrypted => {
                DepositMemo::Encrypted(Memo(vec![0; NoteSize::Payment.bytes()].into_boxed_slice()))
            }
            DepositKind::Derived => DepositMemo::Derived([0; 32]),
        },
    });
    let outputs = deposit(terms, &coin, &note, [0; 32], [0; 32])
        .context("deposit and publication fees exceed available funding")?;
    Ok(fee(&outputs))
}

/// Quoted fees for ordinary publication, with the same worst-case witness
/// allowance as the signer. Service payments are a separate transfer.
#[derive(serde::Serialize)]
pub struct FeeQuote {
    pub rate_sats_per_vbyte: u64,
    pub transcript_bytes: usize,
    pub deposit_miner_sats: u64,
    pub publication_miner_sats: u64,
    pub joint_miner_sats: u64,
    pub refund_and_collection_miner_sats: u64,
    pub total_miner_sats: u64,
    /// Gross service outputs, before the publisher collects them.
    pub publisher_sats: u64,
    /// The publisher pays its own collection fees from the service outputs.
    pub publisher_net_sats: u64,
    /// All miner fees plus net publisher income. Principal is excluded.
    pub participant_cost_sats: u64,
}

/// Read only the public dimensions. The wallet files and keys stay closed.
/// This cannot establish that the actual proofs will fit the chosen capacity.
pub fn quote(directory: impl AsRef<std::path::Path>) -> Result<FeeQuote> {
    let plan = crate::Plan::read(directory)?;
    estimate(&plan)
}

fn estimate(plan: &crate::Plan) -> Result<FeeQuote> {
    let terms = plan.terms()?;
    let q = Quote::new(terms)?;
    let count = terms.funders as u64;
    let deposit_miner_sats =
        check_funding(terms, plan.wallets[0].deposit_sats, plan.deposit)? * terms.sources() as u64;
    let publication_miner_sats = (q.publication - terms.layout.publisher().charge()) * count;
    let joint_miner_sats = q.share * count;
    let sweep = fee(&[pay([0; 32], 0)]);
    let refund_and_collection_miner_sats =
        sweep * (terms.refunds + terms.exits + terms.service_outputs()) as u64;
    let total_miner_sats = deposit_miner_sats
        + publication_miner_sats
        + joint_miner_sats
        + refund_and_collection_miner_sats;
    let publisher_sats = terms.layout.publisher().charge() * count;
    let publisher_net_sats = publisher_sats
        .checked_sub(sweep * terms.service_outputs() as u64)
        .context("publisher cannot collect")?;
    Ok(FeeQuote {
        rate_sats_per_vbyte: RATE,
        transcript_bytes: terms.capacity(),
        deposit_miner_sats,
        publication_miner_sats,
        joint_miner_sats,
        refund_and_collection_miner_sats,
        total_miner_sats,
        publisher_sats,
        publisher_net_sats,
        participant_cost_sats: total_miner_sats + publisher_net_sats,
    })
}

#[derive(serde::Serialize)]
pub struct Alternative {
    pub selected: bool,
    pub deposit: crate::ledger::DepositKind,
    pub carrier: crate::witness::Carrier,
    pub padding: crate::witness::Padding,
    pub publisher: crate::witness::Publisher,
    #[serde(flatten)]
    pub result: Price,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Price {
    Available(FeeQuote),
    Unavailable(String),
}

/// Compare the exact same public plan and requested capacity. Preserve all
/// proof and delivery choices, identify the configured policy and show
/// unsupported alternatives explicitly. Never silently switch policy.
pub fn alternatives(directory: impl AsRef<std::path::Path>) -> Result<Vec<Alternative>> {
    use crate::{
        ledger::DepositKind,
        witness::{Carrier, Padding, Publisher},
    };
    let input = crate::Plan::read(directory)?;
    let mut rows = Vec::new();
    for deposit in [DepositKind::Derived, DepositKind::Encrypted] {
        for carrier in [Carrier::P2wsh, Carrier::Taproot] {
            for padding in [Padding::Bucket, Padding::Tight] {
                for publisher in [Publisher::Direct, Publisher::Service] {
                    let selected = (input.deposit, input.carrier, input.padding, input.publisher)
                        == (deposit, carrier, padding, publisher);
                    let mut plan = input.clone();
                    plan.deposit = deposit;
                    plan.carrier = carrier;
                    plan.padding = padding;
                    plan.publisher = publisher;
                    let result = match plan.prepare().and_then(|plan| estimate(&plan)) {
                        Ok(quote) => Price::Available(quote),
                        Err(e) if !selected => Price::Unavailable(e.to_string()),
                        Err(e) => return Err(e),
                    };
                    rows.push(Alternative {
                        selected,
                        deposit,
                        carrier,
                        padding,
                        publisher,
                        result,
                    });
                }
            }
        }
    }
    Ok(rows)
}

/// One recipient can collect the aggregate. Each line is a positive
/// amount, even when individual lines are too small for a Bitcoin output.
pub(crate) fn invoice_total(payments: &[u64]) -> Result<u64> {
    glyphteck_invoice::invoice_total(payments, crate::ledger::MAX_BATCH_SPENDS)
        .map_err(anyhow::Error::msg)
}

pub(crate) fn check_collection(sats: u64) -> Result<()> {
    glyphteck_invoice::check_collection(sats).map_err(anyhow::Error::msg)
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
    let (output, payload) = invoice(terms, note, to)?;
    funded(coin.sats(), vec![output], change, Some(payload))
}

/// The identical backed note can be paid by its owner or by an external
/// sponsor. A sponsor gets only these two public outputs.
pub(crate) fn invoice(terms: Terms, note: &Envelope, to: Destination) -> Result<(TxOut, Vec<u8>)> {
    let Envelope::Deposit(body) = note else {
        bail!("expected a deposit")
    };
    let source = Quote::new(terms)?.source(body.sats)?;
    let payload = [TAG.as_slice(), &note.encode()?].concat();
    Ok((pay(to, source), payload))
}

fn target(tx: &Transaction, n: usize) -> Result<Destination> {
    destination(tx.output.get(n).context("missing payment")?)
}

/// A sponsor can fund the note without becoming its owner. The on-chain
/// output must cover the actual principal and every agreed fee exactly.
pub(crate) fn backing(terms: Terms, tx: &Transaction) -> Result<(Coin, Envelope)> {
    let raw = read_data(tx)?.strip_prefix(TAG).context("deposit tag")?;
    let note = Envelope::decode(raw)?;
    let Envelope::Deposit(ref body) = note else {
        bail!("missing deposit")
    };
    let coin = Coin::at(tx, 0)?;
    destination(&coin.output)?;
    ensure!(
        coin.sats() == Quote::new(terms)?.source(body.sats)? && note.encode()? == raw,
        "wrong deposit backing"
    );
    Ok((coin, note))
}

pub(crate) fn read_deposit(terms: Terms, coin: &Coin, tx: &Transaction) -> Result<Envelope> {
    let (_, note) = backing(terms, tx)?;
    let outputs = deposit(terms, coin, &note, target(tx, 0)?, target(tx, 1)?)?;
    verify_payment(coin, tx, &outputs)?;
    Ok(note)
}

pub(crate) fn read_sweep(coin: &Coin, tx: &Transaction) -> Result<u64> {
    verify_payment(coin, tx, &sweep(coin, target(tx, 0)?)?)
}

/// A signed funding row keeps the reserve and publisher separate.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Row {
    pub source: Coin,
    pub reserve: Destination,
    pub service: Option<Destination>,
}

impl Row {
    fn outputs(&self, quote: &Quote, parts: &WitnessPlan, index: usize) -> Result<Vec<TxOut>> {
        parts.parent_outputs(
            index,
            &self.source,
            pay(self.reserve, quote.reserve(&self.source)?),
            self.service,
        )
    }

    pub fn sign(&self, parts: &WitnessPlan, index: usize, owner: Key) -> Result<Transaction> {
        ensure!(
            owner.address() == destination(&self.source.output)?,
            "wrong funding key"
        );
        owner.sign(
            &self.source,
            self.outputs(&Quote::new(parts.terms)?, parts, index)?,
        )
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
            row.service.is_some() == terms.layout.publisher().paid(),
            "publisher policy changed"
        );
        for dest in [destination(&row.source.output)?, row.reserve]
            .into_iter()
            .chain(row.service)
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
        terms.layout.publisher().charge(),
        quote.source(principal)?,
        principal + quote.share,
        terms.reveals_per_funder() as u64,
        (terms.layout.pieces().min(terms.layout.group()) * terms.layout.width()) as u64,
    ] {
        plan.extend(value.to_le_bytes());
    }
    for row in rows {
        plan.extend(serialize(&row.source.point));
        plan.extend(serialize(&row.source.output));
        plan.extend(row.reserve);
        if let Some(service) = row.service {
            plan.extend(service);
        }
    }
    ledger.bind_payments(&plan);
    Ok(())
}

/// Each signer commits to all payments and the reserve roster in publication
/// order. The joint transaction reader checks the actual inputs against that roster.
pub(crate) fn distribution(
    parts: &WitnessPlan,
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
    let digest = hash_domain(b"distribution", &[&parts.digest(), &roster]);
    withdrawals(payees, &digest)
}

/// All verified publication chains, before the joint spend.
pub(crate) struct Publication {
    pub rows: Vec<Row>,
    pub parts: WitnessPlan,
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
    let parts = WitnessPlan::read(terms, txs)?;
    check_parents(sources, &txs[..terms.funders], parts)
}

pub(crate) fn check_parents(
    sources: &[Coin],
    parents: &[Transaction],
    parts: WitnessPlan,
) -> Result<Publication> {
    let terms = parts.terms;
    ensure!(
        sources.len() == terms.funders && parents.len() == terms.funders,
        "missing carrier parents"
    );
    let quote = Quote::new(terms)?;
    let mut rows = Vec::with_capacity(terms.funders);
    let mut coins = Vec::with_capacity(terms.funders);
    let mut publisher = Vec::with_capacity(terms.service_outputs());
    for (index, parent) in parents.iter().enumerate() {
        let point = parent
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
            reserve: target(parent, 0)?,
            service: terms
                .layout
                .publisher()
                .paid()
                .then(|| target(parent, 1))
                .transpose()?,
        };
        verify_payment(source, parent, &row.outputs(&quote, &parts, index)?)?;
        coins.push(Coin::at(parent, 0)?);
        if row.service.is_some() {
            publisher.push(Coin::at(parent, 1)?);
        }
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
