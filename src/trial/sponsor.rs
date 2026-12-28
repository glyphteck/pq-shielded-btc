//! A conventional fee payer for data publication. A fresh disconnected
//! stock chain supplies the subsidy. The fee payer controls only its own
//! change. It cannot sign a note or release a reserve.
use super::*;
use bitcoin::{
    Address, Amount, EcdsaSighashType, ScriptBuf, Witness,
    ecdsa::Signature,
    hashes::Hash as _,
    opcodes::all::OP_CHECKSIG,
    script::Builder,
    secp256k1::{Message, PublicKey, Secp256k1, SecretKey, rand::thread_rng},
    sighash::SighashCache,
};
use glyphteck_regtest::spending;

/// A disposable, single-use ECDSA sponsor on regtest. No key import or export.
pub struct Sponsor {
    secret: SecretKey,
    script: ScriptBuf,
}

/// The fee payer picks a confirmed input, retained P2WSH change and a hard
/// limit on new sats spent. Existing reward or anchor value is separate.
pub struct FeeBudget<'a> {
    pub source: &'a Coin,
    pub change: [u8; 32],
    pub max_sats: u64,
}

/// Conservative bid for an optional fee child on a signed split root.
/// The sponsor needs a confirmed coin large enough to keep its change
/// above dust. The anchor contributes the rest of the child's fee.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct FeeReserve {
    pub child_vbytes: usize,
    pub child_fee_sats: u64,
    pub sponsor_sats: u64,
    pub min_input_sats: u64,
}

fn sponsor_script(key: [u8; 33]) -> ScriptBuf {
    Builder::new()
        .push_slice(key)
        .push_opcode(OP_CHECKSIG)
        .into_script()
}

/// Target the size of this transaction plus any fee deficit of the one
/// unconfirmed parent. No other ancestors enter either experiment.
pub(super) struct Bid {
    rate: u64,
    deficit: u64,
}

impl Bid {
    fn single(rate: u64) -> Self {
        Self { rate, deficit: 0 }
    }

    pub(super) fn package(rate: u64, parent: &Transaction, paid: u64) -> Result<Self> {
        let target = Self::single(rate).price(parent.vsize())?;
        Ok(Self {
            rate,
            deficit: target.saturating_sub(paid),
        })
    }

    // Only the length of the single-use key and maximum signature
    // matter here. The signed child replaces the measuring witness.
    fn price_with_change(
        &self,
        tx: &mut Transaction,
        change: [u8; 32],
        credit: u64,
    ) -> Result<(u64, u64)> {
        tx.output.insert(0, pay(change, 0));
        let input = tx.input.last_mut().context("missing fee input")?;
        input.witness = Witness::from_slice(&[&[0; 73][..], sponsor_script([0; 33]).as_bytes()]);
        let fee = self.price(tx.vsize())?;
        let cost = fee
            .checked_sub(credit)
            .context("fee below existing credit")?;
        ensure!(cost > 0, "expected a sponsor contribution");
        Ok((fee, cost))
    }

    fn price(&self, vbytes: usize) -> Result<u64> {
        self.rate
            .checked_mul(u64::try_from(vbytes)?)
            .and_then(|n| n.checked_add(self.deficit))
            .context("fee overflow")
    }
}

fn anchor_child(
    root: &Transaction,
    root_fee: u64,
    rate: u64,
    payer: OutPoint,
) -> Result<Option<(Transaction, u64, Bid)>> {
    let slot = root.output.len().checked_sub(1).context("empty root")?;
    let anchor = Coin::at(root, slot)?;
    if Some(&anchor.output) != crate::channel::fanout::RootFee::Anchor.output().as_ref() {
        return Ok(None);
    }
    ensure!(rate > RATE, "expected a higher package fee rate");
    let mut child = spending(anchor.point, vec![]);
    child.input.push(bitcoin::TxIn {
        previous_output: payer,
        ..Default::default()
    });
    Ok(Some((
        child,
        anchor.sats(),
        Bid::package(rate, root, root_fee)?,
    )))
}

impl FeeReserve {
    pub(crate) fn for_root(root: &Transaction, paid: u64, rate: u64) -> Result<Option<Self>> {
        // No coin, change address or signer needed for a size measurement.
        let Some((mut child, credit, bid)) = anchor_child(root, paid, rate, OutPoint::null())?
        else {
            return Ok(None);
        };
        let (child_fee_sats, sponsor_sats) = bid.price_with_change(&mut child, [0; 32], credit)?;
        let dust = child.output[0].script_pubkey.minimal_non_dust().to_sat();
        Ok(Some(Self {
            child_vbytes: child.vsize(),
            child_fee_sats,
            sponsor_sats,
            min_input_sats: sponsor_sats
                .checked_add(dust)
                .context("fee reserve overflow")?,
        }))
    }
}

impl Sponsor {
    pub fn generate() -> Self {
        Self::single_use(SecretKey::new(&mut thread_rng()))
    }

    #[cfg(test)]
    pub(crate) fn saved(store: &glyphteck_delivery::recovery::Store, label: &str) -> Result<Self> {
        let saved = store.record(label, || {
            Ok(zeroize::Zeroizing::new(
                SecretKey::new(&mut thread_rng()).secret_bytes().to_vec(),
            ))
        })?;
        Ok(Self::single_use(SecretKey::from_slice(
            &saved.reopen()?.recover()?,
        )?))
    }

    fn single_use(secret: SecretKey) -> Self {
        let pk = PublicKey::from_secret_key(&Secp256k1::new(), &secret);
        let script = sponsor_script(pk.serialize());
        Self { secret, script }
    }

    pub fn address(&self) -> Address {
        Address::p2wsh(&self.script, Network::Regtest)
    }

    /// Keep the owner of this program to spend its change.
    pub fn destination(&self) -> [u8; 32] {
        self.script.wscript_hash().to_byte_array()
    }

    /// Pay for one archive commitment in the competing-publisher experiment.
    pub fn post(self, coin: &Coin, anchor: &[u8], change: [u8; 32]) -> Result<(Transaction, u64)> {
        Availability::Commitment.header(anchor)?;
        self.fund(coin, &[data(anchor.to_vec())?], change)
    }

    /// Raise the package bid on an agreed, pre-signed split. Anyone can
    /// consume the anchor. Its value is credited exactly once, toward the
    /// child's fee. No payer, beneficiary or watcher key enters the child.
    pub(crate) fn boost_root(
        self,
        budget: &FeeBudget<'_>,
        root: &Transaction,
        root_fee: u64,
        rate: u64,
    ) -> Result<(Transaction, u64)> {
        let (child, credit, bid) = anchor_child(root, root_fee, rate, budget.source.point)?
            .context("missing fee anchor")?;
        self.pay(budget, child, credit, bid)
    }

    pub(crate) fn fund(
        self,
        coin: &Coin,
        outputs: &[TxOut],
        change: [u8; 32],
    ) -> Result<(Transaction, u64)> {
        self.pay(
            &FeeBudget {
                source: coin,
                change,
                max_sats: coin.sats(),
            },
            spending(coin.point, outputs.to_vec()),
            0,
            Bid::single(RATE),
        )
    }

    /// Preserve every opening and marker. Only fee-only rewards can enter
    /// this path. Callers derive the original fee from the checked layout.
    pub(super) fn increase(
        self,
        budget: &FeeBudget<'_>,
        original: &Transaction,
        original_fee: u64,
        bid: Bid,
    ) -> Result<(Transaction, u64)> {
        ensure!(
            original.output.len() == 1
                && original.output[0].value == Amount::ZERO
                && original.output[0].script_pubkey.is_op_return(),
            "expected a data reveal"
        );
        let coin = budget.source;
        let mut draft = original.clone();
        draft.input.push(bitcoin::TxIn {
            previous_output: coin.point,
            ..Default::default()
        });
        let (replacement, new_fee) = self.pay(budget, draft, original_fee, bid)?;
        let extra = new_fee.checked_sub(original_fee).context("fee decrease")?;
        ensure!(extra > 0 && replacement.output[0].value.to_sat() + extra == coin.sats());
        ensure!(
            replacement.output[1..] == original.output
                && replacement.input.starts_with(&original.input)
        );
        Ok((replacement, new_fee))
    }

    // The caller supplies a new parent, a verified reveal or a child of a
    // verified anchor. The fee key signs ALL, including its own change.
    fn pay(
        self,
        budget: &FeeBudget<'_>,
        mut tx: Transaction,
        credit: u64,
        bid: Bid,
    ) -> Result<(Transaction, u64)> {
        let coin = budget.source;
        ensure!(
            coin.output.script_pubkey == self.script.to_p2wsh(),
            "wrong sponsor"
        );
        ensure!(
            budget.change != self.destination(),
            "reuse of fee input for change"
        );
        let slot = tx.input.len().checked_sub(1).context("missing fee input")?;
        ensure!(tx.input[slot].previous_output == coin.point);
        let available = coin.sats().checked_add(credit).context("fee overflow")?;
        let remaining = tx.output.iter().try_fold(available, |v, out| {
            v.checked_sub(out.value.to_sat())
                .context("insufficient sponsor balance")
        })?;
        let (fee, cost) = bid.price_with_change(&mut tx, budget.change, credit)?;
        ensure!(cost <= budget.max_sats, "outside sponsor budget");
        let value = remaining.checked_sub(fee).context("unfunded fee")?;
        tx.output[0].value = Amount::from_sat(value);
        ensure!(tx.output[0].value >= tx.output[0].script_pubkey.minimal_non_dust());
        let digest = SighashCache::new(&tx).p2wsh_signature_hash(
            slot,
            &self.script,
            coin.output.value,
            EcdsaSighashType::All,
        )?;
        let signed = Signature::sighash_all(
            Secp256k1::new()
                .sign_ecdsa(&Message::from_digest(digest.to_byte_array()), &self.secret),
        );
        tx.input[slot].witness =
            Witness::from_slice(&[signed.to_vec().as_slice(), self.script.as_bytes()]);
        ensure!(fee >= bid.price(tx.vsize())?);
        Ok((tx, fee))
    }
}

#[derive(Serialize)]
pub struct FeeIncrease {
    pub target_sat_vb: u64,
    pub first_reveal_vbytes: usize,
    pub replacement_vbytes: usize,
    pub additional_sats: u64,
    pub tip: bitcoin::BlockHash,
}

#[derive(Serialize)]
pub struct Sponsored<'a> {
    pub scope: &'static str,
    pub pqsb: &'a Report,
    pub sponsor_parent_vbytes: usize,
    pub sponsor_total_vbytes: usize,
    pub sponsor_miner_sats: u64,
    /// Separate branch with the same parent and a replaced first reveal.
    /// Commitment-only publications have no reveal.
    pub increase: Option<FeeIncrease>,
    pub tip: bitcoin::BlockHash,
}

impl Verified {
    /// Publish the exact same reward outputs (or archive commitment) on a
    /// new history. Re-read it by outpoint and apply it to a fresh ledger.
    /// Neither experiment releases any underlying bitcoin principal.
    pub fn sponsored(&self, raised_rate: u64) -> Result<Sponsored<'_>> {
        ensure!(raised_rate > RATE, "expected a higher rate");
        let r = &self.report;
        ensure!(
            r.publisher == Publisher::Direct,
            "expected direct publication"
        );
        let node = RegtestNode::start(Engine::Stock)?;
        let payer = Sponsor::generate();
        node.mine(1, &payer.address())?;
        let booster = Sponsor::generate();
        node.mine(1, &booster.address())?;
        node.mine_empty(COINBASE_MATURITY)?;
        let start = Checkpoint {
            height: node.height()?,
            hash: node.block(node.height()?)?.block_hash(),
        };
        let mut index = Index::new(Network::Regtest, start, [])?;
        let source = Coin::at(&node.block(1)?.txdata[0], 0)?;
        let change = Sponsor::generate();
        let (parent, fee) = payer.fund(&source, &self.data_outputs, change.destination())?;
        let id = parent.compute_txid();
        node.broadcast_and_mine(&parent, start.height + 1, fee)?;
        index.append(&node.block(start.height + 1)?)?;

        let public = r.availability.publish(&self.window)?;
        let mut miner = fee;
        let mut revealed = 0;
        let mut increase = None;
        if let Some(carrier) = r.carrier {
            let layout = Layout::from_parent(&parent)?;
            ensure!(layout.carrier() == carrier && layout.publisher() == Publisher::Direct);
            let terms = Terms::new(1, 0, 1, layout)?;
            let mut bytes = if r.published_credits > 0 {
                PaymentWindow::credit_frames(&self.deposits)?
            } else {
                Vec::new()
            };
            bytes.extend_from_slice(&public.on_chain);
            ensure!(bytes.len() == r.on_chain_bytes && bytes.len() <= terms.capacity());
            bytes.resize(terms.capacity(), 0);
            let plan = WitnessPlan::new(terms, bytes)?;
            let txs = plan.reveals(std::slice::from_ref(&parent))?;
            ensure!(txs.len() == r.reveals);
            // Branch at the confirmed parent. Both histories must deliver
            // every committed byte and give the recipient the same state.
            let raised = RegtestNode::import(Engine::Stock, &node.blocks(node.height()?)?)?;
            let mut alt = index.clone();
            let coin = Coin::at(&raised.block(2)?.txdata[0], 0)?;
            let original = txs.first().context("missing data reveal")?;
            let original_fee = layout.reveal_fee(original.input.len())?;
            let returns = Sponsor::generate();
            let budget = FeeBudget {
                source: &coin,
                change: returns.destination(),
                max_sats: coin.sats(),
            };
            let (replacement, new_fee) =
                booster.increase(&budget, original, original_fee, Bid::single(raised_rate))?;
            let extra = new_fee - original_fee;
            for (i, tx) in txs.iter().enumerate() {
                let fee = layout.reveal_fee(tx.input.len())?;
                let height = node.height()? + 1;
                node.broadcast_and_mine(tx, height, fee)?;
                index.append(&node.block(height)?)?;
                if i == 0 {
                    raised.replace_and_mine((tx, fee), (&replacement, new_fee), height)?;
                } else {
                    raised.broadcast_and_mine(tx, height, fee)?;
                }
                alt.append(&raised.block(height)?)?;
                miner += fee;
                revealed += tx.vsize();
            }
            ensure!(!raised.unspent(&coin)? && node.unspent(&coin)?);
            let tip = self.check_history(raised, &alt, id, &public)?;
            ensure!(index.verify(Network::Regtest, tip).is_err());
            increase = Some(FeeIncrease {
                target_sat_vb: raised_rate,
                first_reveal_vbytes: original.vsize(),
                replacement_vbytes: replacement.vsize(),
                additional_sats: extra,
                tip: tip.hash,
            });
        } else {
            ensure!(r.availability == Availability::Commitment && r.reveals == 0);
        }
        ensure!(r.reveal_vbytes == revealed);
        ensure!(source.sats() - parent.output[0].value.to_sat() == miner);
        ensure!(node.unspent(&Coin::at(&parent, 0)?)?);
        let tip = self.check_history(node, &index, id, &public)?;
        Ok(Sponsored {
            scope: "synthetic credits, classical ECDSA fee input only",
            pqsb: r,
            sponsor_parent_vbytes: parent.vsize(),
            sponsor_total_vbytes: parent.vsize() + revealed,
            sponsor_miner_sats: miner,
            increase,
            tip: tip.hash,
        })
    }

    fn check_history(
        &self,
        node: RegtestNode,
        index: &Index,
        id: bitcoin::Txid,
        public: &crate::availability::Publication,
    ) -> Result<Checkpoint> {
        let r = &self.report;
        let tip = Checkpoint {
            height: node.height()?,
            hash: node.block(node.height()?)?.block_hash(),
        };
        node.stop()?;

        let chain = index.verify(Network::Regtest, tip)?;
        let found = if r.published_credits == 0 {
            chain.published_window(id, r.availability)?
        } else {
            chain.published_after_credits(id, &self.deposits)?
        };
        ensure!(found.bytes() == public.on_chain && found.carrier() == r.carrier);
        let mut book = PaymentBook::new(
            open(&self.deposits)?,
            Position {
                height: 1,
                index: 1,
            },
            0,
        );
        let window = found.apply(&mut book, &public.archive)?;
        ensure!(window.encode()? == self.window.encode()?);
        ensure!(book.ledger().pool() == self.ledger.pool());
        ensure!(book.ledger().tree().root() == self.ledger.tree().root());
        Ok(tip)
    }
}
