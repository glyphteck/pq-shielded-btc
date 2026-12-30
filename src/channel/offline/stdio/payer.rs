//! Review first. Only the identical pinned request may fund the lock.
use super::*;
use crate::{chain::Chain, participant::wallet_seed, pqsb::completed};
use holder::POLICY;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Point {
    txid: String,
    vout: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub(super) session: String,
    chain: Branch,
    issuer: String,
    invoice_id: String,
    invoice: String,
    outpoint: Point,
    capacity_sats: u64,
    refund_blocks: u16,
}

#[derive(Serialize)]
pub(super) struct Review {
    review_id: String,
    issuer: String,
    invoice_id: String,
    payments_sats: Vec<u64>,
    capacity_sats: u64,
    refund_blocks: u16,
    outpoint: Point,
    input_sats: u64,
    lock_script: String,
    lock_sats: u64,
    change_script: String,
    change_sats: u64,
    payout_script: String,
    return_script: String,
    funding_fee_sats: u64,
    claim_fee_sats: u64,
    refund_fee_sats: u64,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Decision {
    height: u32,
    tip: String,
    invoice: OfflineInvoice,
    terms: Contract,
    capacity_sats: u64,
    input: Coin,
    change: [u8; 32],
}

const CONTEXT: &[u8] = b"invoice/v1";

// The private opening and approval are one durable operation. An interrupted
// send can only use this opening, even if the original conversation is gone.
#[derive(Serialize, Deserialize)]
struct Approval {
    review_id: String,
    opening: Vec<u8>,
}

impl Decision {
    fn order<'a>(&'a self, signer: &'a Backup) -> InvoiceOrder<'a> {
        InvoiceOrder {
            invoice: &self.invoice,
            signer,
            terms: self.terms,
            capacity_sats: self.capacity_sats,
        }
    }

    fn id(&self, outputs: &[TxOut]) -> Result<String> {
        Ok(hex::encode(hash_domain(
            b"invoice-review/v1",
            &[&encode(&(self, POLICY, outputs, self.terms.fee(true)?))?],
        )))
    }

    fn read(store: &Store, id: &str) -> Result<Self> {
        ensure!(id.len() == 64 && canonical_hex(id));
        let decision = store
            .existing("seed")?
            .reopen()?
            .recall::<Self>(&format!("review-{id}"), CONTEXT)?
            .context("invoice never reviewed")?;
        Ok(decision)
    }

    // A saved intent is never sufficient evidence of funding. Recover the
    // signed parent and its retained refund from their original owners.
    fn signed(&self, store: &Store) -> Result<Option<(Coin, Transaction)>> {
        let Some(parent) = completed(&store.existing("source")?)? else {
            return Ok(None);
        };
        let outputs = funding(&self.input, &[(self.terms, self.capacity_sats)], self.change)?;
        let locks = funding_plan::signed_locks(&self.input, &outputs, &parent)?;
        let [lock] = locks.as_slice() else {
            anyhow::bail!("expected one channel")
        };
        if funding_plan::approved(
            &store.existing("channel")?,
            self.invoice.id()?,
            self.terms,
            lock,
            POLICY,
        )?
        .is_none()
        {
            return Ok(None);
        }
        Ok(Some((lock.clone(), parent)))
    }
}

fn script(output: &TxOut) -> String {
    hex::encode(output.script_pubkey.as_bytes())
}

pub(super) fn create(store: &Store) -> Result<()> {
    let seed = wallet_seed(store)?;
    holder::channel_key(store)?;
    holder::key(store, "return")?;
    holder::key(store, "change")?;
    let address = holder::key(store, "source")?.address();
    seed.reopen()?.remember("destination", CONTEXT, || Ok(address))?;
    Ok(())
}

pub(super) fn destination(store: &Store) -> Result<Reply> {
    let address = Key::restore(store.existing("source")?)?.address();
    let saved = store
        .existing("seed")?
        .reopen()?
        .recall::<[u8; 32]>("destination", CONTEXT)?
        .context("missing destination")?;
    ensure!(address == saved, "different source");
    for name in ["channel", "return", "change"] {
        store.existing(name)?;
    }
    Ok(Reply::Destination {
        script_pubkey: script(&pay(address, 0)),
    })
}

impl Plan {
    // Both pins must come from the authenticated conversation. Neither is
    // learned from the unauthorised request being checked here.
    fn invoice(&self) -> Result<OfflineInvoice> {
        let (envelope, total) =
            glyphteck_invoice::read(&self.issuer, &self.invoice_id, &self.invoice)
                .map_err(anyhow::Error::msg)?;
        check_return(total, self.capacity_sats)?;
        funding_plan::check_delay(POLICY, self.refund_blocks)?;
        ensure!(
            self.chain.height < MAX_HEIGHT.saturating_sub(u32::from(self.refund_blocks)),
            "refund outside local block limit"
        );
        Ok(OfflineInvoice { envelope })
    }

    fn input(&self, node: &RegtestNode, source: &Backup) -> Result<Coin> {
        let owner = Key::restore(source.clone())?;
        let txid = self.outpoint.txid.parse::<bitcoin::Txid>()?;
        ensure!(txid.to_string() == self.outpoint.txid);
        let tx = Chain::decode(&self.chain.blocks)?
            .into_iter()
            .flat_map(|block| block.txdata)
            .find(|tx| tx.compute_txid() == txid)
            .context("missing input transaction")?;
        let input = Coin::at(&tx, self.outpoint.vout as usize)?;
        ensure!(input.output == pay(owner.address(), input.sats()), "wrong owner");
        let depth = node.unspent_depth(&input)?.context("spent funding input")?;
        ensure!(
            !tx.is_coinbase() || depth >= bitcoin::blockdata::constants::COINBASE_MATURITY,
            "immature coinbase"
        );
        Ok(input)
    }

    pub(super) fn review(&self, store: &Store, observer: &mut Observer) -> Result<Reply> {
        let invoice = self.invoice()?;
        let record = store.existing("seed")?.reopen()?;
        let source = store.existing("source")?;
        observer.observe(&self.chain, |node| {
            let input = self.input(node, &source)?;
            let address = record
                .recall::<[u8; 32]>("destination", CONTEXT)?
                .context("missing source")?;
            ensure!(input.output == pay(address, input.sats()));
            let signer = store.existing("channel")?;
            let returned = Key::restore(store.existing("return")?)?.address();
            let terms = holder::payer(&signer, returned, &invoice, self.refund_blocks)?;
            let decision = Decision {
                height: self.chain.height,
                tip: self.chain.tip.clone(),
                invoice,
                terms,
                capacity_sats: self.capacity_sats,
                input,
                change: Key::restore(store.existing("change")?)?.address(),
            };
            let orders = [decision.order(&signer)];
            let plan = InvoiceFunding::review(&decision.input, &orders, decision.change, POLICY)?;
            let [lock, change] = plan.outputs() else {
                anyhow::bail!("expected one channel and change")
            };
            let review_id = decision.id(plan.outputs())?;
            if let Some(prior) = record.recall::<Approval>("approval", CONTEXT)? {
                ensure!(review_id == prior.review_id, "different funding decision");
            }
            let saved = record.remember(&format!("review-{review_id}"), CONTEXT, || {
                Ok(decision.clone())
            })?;
            ensure!(saved == decision);
            Ok(Reply::Review(Review {
                review_id,
                issuer: self.issuer.clone(),
                invoice_id: self.invoice_id.clone(),
                payments_sats: decision.invoice.payments_sats().to_vec(),
                capacity_sats: self.capacity_sats,
                refund_blocks: self.refund_blocks,
                outpoint: self.outpoint.clone(),
                input_sats: decision.input.sats(),
                lock_script: script(lock),
                lock_sats: lock.value.to_sat(),
                change_script: script(change),
                change_sats: change.value.to_sat(),
                payout_script: script(&pay(terms.payout, 0)),
                return_script: script(&pay(terms.change, 0)),
                funding_fee_sats: plan.fee_sats(),
                claim_fee_sats: terms.fee(false)?,
                refund_fee_sats: terms.fee(true)?,
            }))
        })
    }
}

// One encrypted approval id is sufficient to resume, even after the
// conversation disappears. An unapproved quote cannot authorize a payment.
pub(super) fn fund(store: &Store, auth: &Authorization, observer: &mut Observer) -> Result<Reply> {
    let decision = Decision::read(store, &auth.review_id)?;
    let seed = store.existing("seed")?;
    let record = seed.reopen()?;
    if let Some(prior) = record.recall::<Approval>("approval", CONTEXT)? {
        ensure!(prior.review_id == auth.review_id, "another invoice approved");
    } else {
        ensure!(auth.chain.tip == decision.tip, "stale review");
    }
    observer.observe(&auth.chain, |node| {
        ensure!(
            auth.chain.height >= decision.height
                && node.block(decision.height)?.block_hash().to_string() == decision.tip
                && node.unspent(&decision.input)?,
            "reviewed funding input unavailable"
        );
        ensure!(
            auth.chain.height < MAX_HEIGHT - u32::from(decision.terms.refund_blocks),
            "refund outside local block limit"
        );
        let signer = store.existing("channel")?;
        let orders = [decision.order(&signer)];
        let plan = InvoiceFunding::review(&decision.input, &orders, decision.change, POLICY)?;
        ensure!(decision.id(plan.outputs())? == auth.review_id, "review changed");
        ensure!(
            Key::restore(store.existing("return")?)?.address() == decision.terms.change
                && Key::restore(store.existing("change")?)?.address() == decision.change,
            "missing return or change key"
        );
        let source = store.existing("source")?;
        let approved = record.remember("approval", CONTEXT, || {
            ensure!(
                source.reopen()?.signing_state()? == SigningState::Unused,
                "missing approval for committed input"
            );
            Ok(Approval {
                review_id: auth.review_id.clone(),
                opening: orders[0].opening(&Wallet::from_backup(&seed)?)?,
            })
        })?;
        ensure!(approved.review_id == auth.review_id);
        let (parent, _) = plan.sign(source)?;
        let (_, retained) = decision.signed(store)?.context("incomplete funding")?;
        ensure!(retained == parent, "different retained parent");
        node.check_spend(&parent, plan.fee_sats())?;
        Ok(Reply::Fund(Signed::new(&parent)))
    })
}

fn approved(store: &Store, review_id: &str) -> Result<(Decision, Coin, Approval)> {
    let approval = store
        .existing("seed")?
        .reopen()?
        .recall::<Approval>("approval", CONTEXT)?
        .context("missing approval")?;
    ensure!(approval.review_id == review_id, "wrong approval");
    let decision = Decision::read(store, review_id)?;
    let (lock, _) = decision.signed(store)?.context("funding incomplete")?;
    Ok((decision, lock, approval))
}

pub(super) fn send(store: &Store, node: &RegtestNode, review_id: &str) -> Result<Reply> {
    let (decision, lock, approval) = approved(store, review_id)?;
    let depth = node.unspent_depth(&lock)?.context("missing lock")?;
    let at = node
        .height()?
        .checked_sub(depth)
        .and_then(|height| height.checked_add(1))
        .context("bad depth")?;
    let signer = store.existing("channel")?;
    let order = decision.order(&signer);
    let wallet = Wallet::from_backup(&store.existing("seed")?)?;
    let channel = order.open(&approval.opening, node, at, lock)?;
    let bytes = decision.invoice.send(channel, node, &wallet, &signer)?;
    Ok(Reply::Send {
        invoice_id: hex::encode(decision.invoice.id()?),
        packet: hex::encode(bytes),
    })
}

pub(super) fn refund(store: &Store, node: &RegtestNode, review_id: &str) -> Result<Reply> {
    let (_, lock, _) = approved(store, review_id)?;
    let (ticket, bytes) = RefundTicket::restore(&store.existing("channel")?, &lock)?;
    ensure!(
        ticket.inspect(node, &bytes)? == RefundStatus::Ready,
        "refund unavailable"
    );
    Ok(Reply::Refund(Signed::new(&ticket.open(&bytes)?.1)))
}

pub(super) fn status(store: &Store, node: &RegtestNode) -> Result<Reply> {
    let record = store.existing("seed")?.reopen()?;
    let Some(approval) = record.recall::<Approval>("approval", CONTEXT)? else {
        ensure!(
            store.existing("source")?.reopen()?.signing_state()? == SigningState::Unused,
            "missing approval for committed input"
        );
        record
            .recall::<[u8; 32]>("destination", CONTEXT)?
            .context("missing destination")?;
        return Ok(Reply::PayerStatus {
            review_id: None,
            status: Status::new(State::Destination, None, None),
        });
    };
    let review_id = approval.review_id;
    let decision = Decision::read(store, &review_id)?;
    let id = Some(hex::encode(decision.invoice.id()?));
    let Some((lock, parent)) = decision.signed(store)? else {
        return Ok(Reply::PayerStatus {
            review_id: Some(review_id),
            status: Status::new(State::FundingPending, id, None),
        });
    };
    let (ticket, bytes) = RefundTicket::restore(&store.existing("channel")?, &lock)?;
    let status = match ticket.inspect(node, &bytes)? {
        RefundStatus::Unavailable => {
            node.check_spend(&parent, crate::pqsb::fee(&parent.output))?;
            Status::new(State::FundingUnconfirmed, id, None)
        }
        RefundStatus::Waiting(left) => Status::new(State::Funded, id, Some(left)),
        RefundStatus::Ready => Status::new(State::RefundReady, id, Some(0)),
        RefundStatus::OtherConfirmed(_) => Status::new(State::LockSpent, id, None),
        RefundStatus::Returned(output) => {
            let coin = Coin::at(&ticket.open(&bytes)?.1, 0)?;
            Status::new(State::Refunded, id, None)
                .observe_output(&store.existing("return")?, &coin, output)?
        }
        RefundStatus::Competing(_) | RefundStatus::InMempool => {
            anyhow::bail!("unexpected pending spend")
        }
    };
    Ok(Reply::PayerStatus {
        review_id: Some(review_id),
        status,
    })
}
