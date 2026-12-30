//! The application reader follows confirmed outputs. Core checks the private execution proof.
use crate::{
    p2mr,
    program::{Program, authorize},
};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Amount, ScriptBuf, Transaction, TxIn, TxOut, hashes::Hash as _, script::PushBytesBuf,
};
use borsh::BorshDeserialize;
use glyphteck_binding::{Coin as Output, Context as Spend, Hash};
use glyphteck_payments::{Effect, Payment};
use glyphteck_regtest::{Coin, RegtestNode as Node, read_data, spending};

pub const RATE: u64 = 2;
pub const PROOF_FEE: u64 = RATE * 68_000;

pub fn mine(node: &Node, tx: &Transaction, height: u32, fee: u64) -> Result<()> {
    let size = tx.vsize() as u64;
    eprintln!("block {height}   {size} vB   {fee} miner sats");
    ensure!(size * RATE <= fee, "payment exceeds the signed budget");
    node.broadcast_and_mine(tx, height, fee)
}

pub fn owner_fee(tx: &Transaction) -> u64 {
    RATE * p2mr::owner_size(tx)
}

pub fn state_fee(deposit: bool) -> u64 {
    PROOF_FEE
        + if deposit {
            RATE * p2mr::added_size()
        } else {
            0
        }
}

/// The state coin is spent last. A deposit adds a P2MR input at position zero.
/// Verify the public wallet profile independently of Core's script execution.
fn confirmed<'a>(tx: &'a Transaction, image: Hash, previous: &[&Coin]) -> Result<&'a [u8]> {
    ensure!(
        tx.input
            .iter()
            .map(|i| i.previous_output)
            .eq(previous.iter().map(|c| c.point))
    );
    let w = &tx.input.last().context("missing state input")?.witness;
    ensure!(w.len() == 4 && w[0] == image);
    let spent: Vec<_> = previous.iter().map(|c| c.output.clone()).collect();
    let ctx = Spend::from_spend(tx, &spent, image, &w[1], &w[2]).context("confirmed spend")?;
    match ctx.inputs.as_slice() {
        [current] if current.state.is_some() => {}
        [extra, current] if extra.state.is_none() && current.state.is_some() => {
            p2mr::verify_owner(tx, &spent)?;
        }
        _ => anyhow::bail!("expected one state and at most one depositor"),
    }
    Ok(&w[2])
}

fn to_output(coin: Output) -> TxOut {
    TxOut {
        value: Amount::from_sat(coin.sats),
        script_pubkey: ScriptBuf::from_bytes(coin.script),
    }
}

pub fn genesis<S: Payment>(
    image: Hash,
    funding: &Coin,
    data: &S::Genesis,
) -> Result<(Transaction, S)> {
    let point = funding.point;
    let metadata = ScriptBuf::new_op_return(PushBytesBuf::try_from(borsh::to_vec(data)?)?);
    let build = |available| -> Result<(Transaction, S)> {
        let (state, change) = S::open(point.txid.to_byte_array(), point.vout, available, data)
            .context("opening payment state")?;
        let plan =
            Effect::plan(image, available, Some(state), change).context("opening amounts")?;
        let mut outputs: Vec<_> = plan.outputs.into_iter().map(to_output).collect();
        outputs.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: metadata.clone(),
        });
        Ok((
            spending(point, outputs),
            plan.next.context("initial state")?,
        ))
    };
    let fee = owner_fee(&build(funding.sats())?.0);
    let (tx, state) = build(funding.sats().checked_sub(fee).context("opening fee")?)?;
    ensure!(
        owner_fee(&tx) == fee,
        "opening changed the quoted output count"
    );
    Ok((tx, state))
}

pub fn metadata<T: BorshDeserialize>(tx: &Transaction) -> Result<T> {
    Ok(borsh::from_slice(read_data(tx)?)?)
}

pub struct Locked<S> {
    pub image: Hash,
    pub state: S,
    pub coin: Coin,
}

impl<S: Payment + Clone> Locked<S> {
    pub fn read_opening(
        tx: &Transaction,
        image: Hash,
        funding: &Coin,
        data: &S::Genesis,
    ) -> Result<Self> {
        let (expected, state) = genesis::<S>(image, funding, data)?;
        ensure!(tx.compute_txid() == expected.compute_txid());
        p2mr::verify_owner(tx, std::slice::from_ref(&funding.output))?;
        Ok(Self {
            image,
            state,
            coin: Coin::at(tx, 0)?,
        })
    }

    pub(crate) fn transaction(
        &self,
        event: &S::Event,
        funding: Option<&Coin>,
    ) -> Result<(Transaction, Option<S>)> {
        let plan = self
            .state
            .plan(
                self.image,
                self.coin.sats(),
                funding.map(Coin::sats),
                state_fee(funding.is_some()),
                event,
            )
            .context("invalid payment transition")?;
        let mut tx = spending(
            self.coin.point,
            plan.outputs.into_iter().map(to_output).collect(),
        );
        if let Some(extra) = funding {
            tx.input.insert(
                0,
                TxIn {
                    previous_output: extra.point,
                    ..TxIn::default()
                },
            );
        }
        Ok((tx, plan.next))
    }

    pub fn construct(
        &self,
        program: &Program,
        payment: (S::Event, S::Secrets),
        funding: Option<(Coin, p2mr::Key)>,
    ) -> Result<Transaction> {
        ensure!(program.id() == self.image);
        let (event, secrets) = payment;
        let (mut tx, _) = self.transaction(&event, funding.as_ref().map(|(coin, _)| coin))?;
        let mut spent = vec![self.coin.output.clone()];
        if let Some((coin, key)) = funding {
            spent.insert(0, coin.output);
            key.sign(&mut tx, &spent)?;
        }
        authorize(
            program,
            &mut tx,
            &spent,
            &borsh::to_vec(&event)?,
            self.state.clone(),
            secrets,
        )?;
        Ok(tx)
    }

    /// Read the new application state only after a node has confirmed this transaction.
    pub fn read(
        &self,
        tx: &Transaction,
        funding: Option<&Coin>,
    ) -> Result<(Option<Self>, S::Event)> {
        let mut previous = Vec::from_iter(funding);
        previous.push(&self.coin);
        let event = borsh::from_slice(confirmed(tx, self.image, &previous)?)?;
        let (template, next) = self.transaction(&event, funding)?;
        ensure!(
            tx.compute_txid() == template.compute_txid(),
            "unexpected application outputs"
        );
        let next = match next {
            Some(state) => Some(Self {
                image: self.image,
                state,
                coin: Coin::at(tx, 0)?,
            }),
            None => None,
        };
        Ok((next, event))
    }
}
