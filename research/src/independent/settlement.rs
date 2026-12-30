//! Attach independent holder authorizations to successive live outputs.
//! The recipient can attach another holder's proof without their openings.
//! The owner can prove a withdrawal locally in one pass.
use super::*;
use crate::{chain, p2mr, participant::Invoice, program};
use glyphteck_binding::Context as Spend;
use glyphteck_delivery::{local::encode, recovery::Store};
use glyphteck_payments::pool::Deposit;
use glyphteck_regtest::{RegtestNode as Node, spending};
use rolling::{Approval, Evidence};
use zeroize::Zeroizing;

pub(super) struct Live {
    pub book: Book,
    /// Output zero identifies the end of the selected history. It is
    /// the last holder's payout when no pool backing remains.
    pub endpoint: Coin,
    image: Hash,
}

// The action is part of the durable retry key. Keep each intent distinct.
#[derive(serde::Serialize)]
pub(super) enum OwnerAction {
    Pay(Vec<(Invoice, u64)>),
    Merge,
    Withdraw(u64),
    PayAndWithdraw {
        sats: u64,
        payment: (Invoice, u64),
    },
}

impl OwnerAction {
    pub(super) fn withdrawal(sats: u64, payment: Option<plan::Order<Invoice>>) -> Self {
        match payment {
            None => Self::Withdraw(sats),
            Some(order) => Self::PayAndWithdraw {
                sats,
                payment: (order.recipient, order.sats),
            },
        }
    }
}

impl Live {
    pub fn open(book: Book, opening: &Transaction, image: Hash) -> Result<Self> {
        Self::resume(book, Coin::at(opening, 0)?, image)
    }

    pub fn resume(book: Book, coin: Coin, image: Hash) -> Result<Self> {
        ensure!(
            coin.point.vout == 0
                && coin.output.script_pubkey.as_bytes() == lock(image, book.state()?.root())
                && coin.sats() == book.tip().balance,
            "unfunded root"
        );
        Ok(Self {
            book,
            endpoint: coin,
            image,
        })
    }

    pub fn active(&self) -> Option<&Coin> {
        self.book.tip().pool.as_ref().map(|_| &self.endpoint)
    }

    pub fn backing(&self) -> Result<&Coin> {
        self.active().context("pool closed")
    }

    fn spent(&self, extra: Option<&Coin>) -> Result<Vec<TxOut>> {
        let mut inputs: Vec<_> = extra.into_iter().map(|c| c.output.clone()).collect();
        inputs.push(self.backing()?.output.clone());
        Ok(inputs)
    }

    fn template(&self, event: &Event, extra: Option<&Coin>, paths: &Pool) -> Result<Transaction> {
        let outputs = self
            .book
            .state()?
            .advance(paths, extra.map(Coin::sats), event)
            .and_then(|change| change.outputs(self.image))
            .context("invalid live payment or spent marker")?;
        let mut tx = spending(
            self.backing()?.point,
            outputs
                .into_iter()
                .map(|out| TxOut {
                    value: Amount::from_sat(out.sats),
                    script_pubkey: ScriptBuf::from_bytes(out.script),
                })
                .collect(),
        );
        if let Some(source) = extra {
            tx.input.insert(
                0,
                bitcoin::TxIn {
                    previous_output: source.point,
                    ..Default::default()
                },
            );
        }
        Ok(tx)
    }

    fn build(
        &self,
        event: Event,
        extra: Option<&Coin>,
        paths: Pool,
        evidence: Evidence,
    ) -> Result<(Transaction, rolling::Request)> {
        let tx = self.template(&event, extra, &paths)?;
        let state = self.book.state()?.clone();
        let spend = Spend::from_spend(
            &tx,
            &self.spent(extra)?,
            self.image,
            &state.root(),
            &borsh::to_vec(&event)?,
        )
        .context("invalid live transaction")?;
        let request = rolling::Request {
            spend,
            evidence,
            state,
            paths,
        };
        request
            .check()
            .context("authorization does not cover the live payment")?;
        Ok((tx, request))
    }

    pub(super) fn request(
        &self,
        authorized: Authorized,
    ) -> Result<(Transaction, rolling::Request)> {
        let path = self.book.anchor(authorized.position, authorized.anchor)?;
        let paths = self.book.tip().pool()?.update_paths(&authorized.event);
        self.build(
            authorized.event,
            None,
            paths,
            Evidence::Certified(rolling::Authorization {
                spend: authorized.authorization,
                path,
            }),
        )
    }

    pub(super) fn deposit_request(
        &self,
        source: &Coin,
        credit: Deposit,
    ) -> Result<(Transaction, rolling::Request)> {
        let event = Event::Deposit(credit);
        let paths = self.book.tip().pool()?.update_paths(&event);
        self.build(
            event,
            Some(source),
            paths,
            Evidence::Direct(Secrets::Deposit),
        )
    }

    pub(super) fn owner_request(&self, draft: Draft) -> Result<(Transaction, rolling::Request)> {
        let Draft {
            position,
            anchor,
            action: (event, secrets),
        } = draft;
        ensure!(
            self.book.state()?.history.latest() == Some(position)
                && anchor.coin.point.txid.to_byte_array() == self.book.tip().id,
            "owner needs the current witness"
        );
        let paths = anchor
            .state
            .witness(&event, &secrets)
            .context("missing owner paths")?;
        self.build(event, None, paths, Evidence::Direct(secrets))
    }

    fn prove_direct(
        &self,
        guest: &Program,
        tx: &mut Transaction,
        request: &rolling::Request,
    ) -> Result<()> {
        ensure!(guest.id() == self.image && matches!(request.check(), Some(Approval::Direct)));
        let input = Zeroizing::new(borsh::to_vec(request)?);
        program::prove_into(tx, |path| guest.prove(path, &request.spend, &input))
    }

    /// Add a personal coin without asking any existing holder to sign.
    /// The node checks the public state proof and the separate owner input.
    pub(super) fn deposit(
        &self,
        source: &Coin,
        credit: Deposit,
        key: p2mr::Key,
        guest: &Program,
    ) -> Result<Transaction> {
        let (mut tx, request) = self.deposit_request(source, credit)?;
        self.prove_direct(guest, &mut tx, &request)?;
        key.sign(&mut tx, &self.spent(Some(source))?)?;
        Ok(tx)
    }

    /// One holder supplies every input. Only a deliberate fixed withdrawal
    /// may share its update with an onward invoice and private change.
    pub(super) fn prepare_owner(
        &self,
        wallet: &Wallet,
        view: &WalletWitness,
        intent: OwnerAction,
    ) -> Result<(Transaction, rolling::Request)> {
        let (orders, withdrawal) = match intent {
            OwnerAction::Pay(orders) => {
                ensure!(
                    (1..=2).contains(&orders.len()),
                    "expected one or two recipients"
                );
                (orders, None)
            }
            OwnerAction::Merge => (vec![], None),
            OwnerAction::Withdraw(sats) => (vec![], Some(sats)),
            OwnerAction::PayAndWithdraw { sats, payment } => (vec![payment], Some(sats)),
        };
        let recipients = orders
            .into_iter()
            .map(|(invoice, sats)| Ok((invoice.address()?, sats)))
            .collect::<Result<Vec<_>>>()?;
        let action = view.spend(wallet, recipients, withdrawal, PROOF_FEE)?;
        self.owner_request(self.book.draft(view, action)?)
    }

    /// An owner spend stays inside the holder's process. Persist
    /// only the proved transaction, never an opening or intermediate receipt.
    pub(super) fn spend(
        &mut self,
        node: &Node,
        store: &Store,
        guest: &Program,
        wallet: &Wallet,
        view: &WalletWitness,
        intent: OwnerAction,
    ) -> Result<(Applied, Transaction)> {
        let state = self.book.state()?;
        ensure!(
            guest.id() == self.image
                && view.root() == state.tip.root
                && node.unspent(self.backing()?)?,
            "wrong live state"
        );
        view.check_owner(wallet)?;
        let identity = encode(&(self.backing()?, state.root(), wallet.owner(), &intent))?;
        let slot = format!(
            "spend-{}",
            hex::encode(hash(b"independent-notes/owner/v1\0", &identity))
        );
        let payment = store.remember(&slot, &identity, || {
            let (mut tx, request) = self.prepare_owner(wallet, view, intent)?;
            self.prove_direct(guest, &mut tx, &request)?;
            Ok(tx)
        })?;
        self.settle(node, payment)
    }

    /// A race only invalidates the outer transaction. Name its recovery
    /// slot by the live input and certificate so a new branch can rebind.
    pub fn submit(
        &mut self,
        node: &Node,
        store: &Store,
        guest: &Program,
        certificate: &Certificate,
    ) -> Result<(Applied, Transaction)> {
        ensure!(
            guest.id() == self.image && node.unspent(self.backing()?)?,
            "wrong live state"
        );
        let authorized = self.book.verify(certificate)?;
        let prior = authorized.anchor;
        let (mut tx, req) = self.request(authorized)?;
        let Some(Approval::Compose(image, journal)) = req.check() else {
            anyhow::bail!("inconsistent authorization")
        };
        let identity = encode(&(
            tx.compute_txid(),
            certificate.tx.compute_wtxid(),
            req.state.root(),
        ))?;
        let slot = format!(
            "bind-{}",
            hex::encode(hash(b"independent-notes/attachment/v1\0", &identity))
        );
        let payment = store.remember(&slot, &identity, || {
            let input = borsh::to_vec(&req)?;
            let seal = &certificate.tx.input[0].witness[3];
            program::prove_into(&mut tx, |path| {
                guest.compose(path, &req.spend, &input, image, &journal, seal)
            })?;
            Ok(tx)
        })?;
        let reused = prior != self.book.tip().id;
        let settled = self.settle(node, payment)?;
        eprintln!("used historical authorization   {reused}");
        Ok(settled)
    }

    fn settle(&mut self, node: &Node, payment: Transaction) -> Result<(Applied, Transaction)> {
        chain::mine(node, &payment, node.height()? + 1, PROOF_FEE)?;
        let step = self.confirm(&payment, None)?;
        Ok((step, payment))
    }

    /// Read the exact node-accepted transaction against the pinned image.
    /// Any historical authorization root stays inside the proof.
    pub fn confirm(&mut self, tx: &Transaction, extra: Option<&Coin>) -> Result<Applied> {
        let spent = self.spent(extra)?;
        ensure!(tx.input.len() == spent.len(), "wrong number of inputs");
        let w = &tx.input.last().context("missing live input")?.witness;
        ensure!(
            w.len() == 4 && w[0] == self.image && w[1] == self.book.state()?.root(),
            "wrong state or program"
        );
        let event: Event = borsh::from_slice(&w[2])?;
        let paths = self.book.tip().pool()?.update_paths(&event);
        let template = self.template(&event, extra, &paths)?;
        ensure!(
            tx.compute_txid() == template.compute_txid(),
            "unexpected outputs or state input"
        );
        if extra.is_some() {
            p2mr::verify_owner(tx, &spent)?;
        }
        glyphteck_prover::verify_transaction(tx, &spent)?;
        let endpoint = Coin::at(tx, 0)?;
        let applied = self.book.apply(vec![(event, extra.map(Coin::sats))])?;
        self.endpoint = endpoint;
        Ok(applied)
    }

    pub fn withdrawal(&self, tx: &Transaction) -> Result<Coin> {
        let [payout] = self.book.tip().payouts.as_slice() else {
            anyhow::bail!("expected exactly one payout")
        };
        let coin = Coin::at(tx, usize::from(self.active().is_some()))?;
        ensure!(
            coin.sats() == payout.sats
                && coin.output.script_pubkey.as_bytes() == glyphteck_payments::p2mr(payout.root)
        );
        Ok(coin)
    }
}
