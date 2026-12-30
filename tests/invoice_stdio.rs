//! Exercise the installed protocol from independent disposable local homes.
//! The review stops before approval. Only the separately selected lifecycle
//! test signs one funding input and proves one private increment.
#![cfg(unix)]

use anyhow::{Context, Result, ensure};
use bitcoin::{Address, Network, ScriptBuf, Transaction, consensus::deserialize};
use pq_shielded_btc::regtest::{Coin, Engine, RegtestNode};
use serde_json::{Value, json};
use std::{
    cell::Cell,
    env,
    fs::{self, DirBuilder},
    io::{Read, Write},
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Instant,
};

struct Client {
    role: &'static str,
    home: PathBuf,
    session: String,
    funding_signatures: Cell<usize>,
}

impl Client {
    fn new(role: &'static str) -> Result<Self> {
        let nonce = hex::encode(rand::random::<[u8; 32]>());
        let home = env::temp_dir().join(format!("invoice-{nonce}"));
        DirBuilder::new().mode(0o700).create(&home)?;
        Ok(Self {
            role,
            home,
            session: String::new(),
            funding_signatures: Cell::new(0),
        })
    }

    fn start(&self) -> Result<Child> {
        Ok(Command::new(env!("CARGO_BIN_EXE_pq-shielded-btc"))
            .args(["invoice-regtest", self.role])
            .current_dir(&self.home)
            .env_clear()
            .env("HOME", &self.home)
            .env("TMPDIR", &self.home)
            .env("RAYON_NUM_THREADS", "4")
            .env("PATH", env::var_os("PATH").context("missing tool path")?)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?)
    }

    fn write(child: &mut Child, request: &Value) -> Result<()> {
        let body = serde_json::to_vec(request)?;
        let pipe = child.stdin.as_mut().context("missing pipe")?;
        pipe.write_all(&u32::try_from(body.len())?.to_le_bytes())?;
        pipe.write_all(&body)?;
        Ok(())
    }

    // Consume exactly the first reply while the same pipe is still live.
    fn first(&self, request: Value) -> Result<(Child, Value)> {
        let mut child = self.start()?;
        Self::write(&mut child, &request)?;
        let out = child.stdout.as_mut().context("missing output")?;
        let mut prefix = [0; 4];
        out.read_exact(&mut prefix)?;
        let count = u32::from_le_bytes(prefix) as usize;
        ensure!(count <= 16 * 1024 * 1024);
        let mut body = vec![0; count];
        out.read_exact(&mut body)?;
        let reply: Value = serde_json::from_slice(&body)?;
        ensure!(reply["op"] == request["op"]);
        Ok((child, reply))
    }

    fn create(&mut self, request: Value, next: &str) -> Result<Value> {
        let (child, reply) = self.first(request)?;
        let id = reply["session"].as_str().context("missing local locator")?;
        ensure!(reply == json!({"op":"create","session":id}));
        ensure!(id.len() == 64 && hex::encode(hex::decode(id)?) == id);
        self.session = id.to_owned();
        self.finish(child, json!({"op":next,"session":id}))?
            .context("assigned session refused on original pipe")
    }

    fn call(&self, mut request: Value) -> Result<Option<Value>> {
        if request["op"] != "create" && request.get("session").is_none() {
            request["session"] = json!(self.session);
        }
        self.finish(self.start()?, request)
    }

    // Close stdin and wait for EOF. Check the absence of extra stdout.
    fn finish(&self, mut child: Child, request: Value) -> Result<Option<Value>> {
        Self::write(&mut child, &request)?;
        drop(child.stdin.take());
        let output = child.wait_with_output()?;
        // Count only the existing aggregate completion diagnostic. Do not
        // print either pipe or persist the child process's diagnostics.
        let signatures = output
            .stderr
            .split(|&b| b == b'\n')
            .filter(|line| line.starts_with(b"PQSB sign finished in "))
            .count();
        self.funding_signatures
            .set(self.funding_signatures.get() + signatures);
        if !output.status.success() {
            ensure!(output.status.code() == Some(1) && output.stdout.is_empty());
            return Ok(None);
        }
        let (prefix, bytes) = output.stdout.split_first_chunk::<4>().context("short reply")?;
        ensure!(u32::from_le_bytes(*prefix) as usize == bytes.len());
        let reply: Value = serde_json::from_slice(bytes)?;
        ensure!(reply["op"] == request["op"]);
        Ok(Some(reply))
    }

    fn ok(&self, request: Value) -> Result<Value> {
        self.call(request)?.context("unexpected invoice refusal")
    }

    fn status(
        &self,
        chain: &Value,
        quote: &Value,
        state: &str,
        sats: u64,
        left: Option<u32>,
    ) -> Result<Value> {
        let status = self
            .ok(json!({"op":"status","chain":chain}))
            .with_context(|| format!("reopening {} for {state}", self.role))?;
        ensure!(
            status["state"] == state
                && status["invoice_id"] == quote["invoice_id"]
                && status["available_sats"] == sats
                && status["confirmations"] == u32::from(sats > 0)
                && status.get("blocks_before_refund") == Some(&json!(left)),
            "wrong {} observation for {state}",
            self.role
        );
        if self.role == "payer" {
            ensure!(status["review_id"] == quote["review_id"], "approval changed");
        } else {
            ensure!(
                status.get("review_id").is_none(),
                "private approval disclosed"
            );
        }
        Ok(status)
    }

    fn refuse(&self, request: Value) -> Result<()> {
        ensure!(self.call(request)?.is_none(), "unexpected acceptance");
        Ok(())
    }

    fn relocate(&mut self) -> Result<()> {
        let moved = self.home.with_extension("moved");
        ensure!(!moved.try_exists()?);
        fs::rename(&self.home, &moved)?;
        self.home = moved;
        Ok(())
    }

    fn root(&self) -> Result<PathBuf> {
        let state = self.home.join(".local/state/glyphteck-shielded-bitcoin");
        let mut entries = fs::read_dir(state)?;
        let only = entries.next().context("missing invoice store")??;
        ensure!(entries.next().is_none(), "unexpected extra session");
        Ok(only.path())
    }

    // Move a single synthetic record aside, without cloning it. A missing
    // record must remain missing after the refused operation.
    fn missing(&self, relative: &str, request: Value) -> Result<()> {
        let original = self.root()?.join(relative);
        let held = self.home.join("held");
        fs::rename(&original, &held)?;
        self.refuse(request)?;
        ensure!(!original.try_exists()?, "missing state was replaced");
        fs::rename(held, original)?;
        Ok(())
    }
}

fn branch(node: &RegtestNode) -> Result<Value> {
    let (height, tip) = node.tip()?;
    Ok(json!({"height":height,"tip":tip.to_string(),"blocks":node.blocks(height)?}))
}

fn prefund(script: &str) -> Result<(Value, Transaction)> {
    let program = ScriptBuf::from_bytes(hex::decode(script)?);
    let address = Address::from_script(&program, Network::Regtest)?;
    let node = RegtestNode::start(Engine::Stock)?;
    node.mine(1, &address)?;
    node.mine_empty(bitcoin::blockdata::constants::COINBASE_MATURITY)?;
    let coinbase = node.block(1)?.txdata[0].clone();
    let chain = branch(&node)?;
    node.stop()?;
    Ok((chain, coinbase))
}

fn proposal(chain: &Value, issued: &Value, coinbase: &Transaction) -> Value {
    json!({
        "op":"review","issuer":issued["issuer"],"invoice_id":issued["invoice_id"],
        "invoice":issued["invoice"],"chain":chain,
        "outpoint":{"txid":coinbase.compute_txid().to_string(),"vout":0},
        "capacity_sats":1_400_000,"refund_blocks":12
    })
}

fn checked_review<'a>(
    quote: &'a Value,
    request: &Value,
    coinbase: &Transaction,
    payments: &[u64],
) -> Result<&'a str> {
    ensure!(quote["issuer"] == request["issuer"] && quote["invoice_id"] == request["invoice_id"]);
    ensure!(quote["payments_sats"] == json!(payments));
    ensure!(quote["outpoint"] == request["outpoint"]);
    ensure!(quote["capacity_sats"] == 1_400_000 && quote["refund_blocks"] == 12);
    ensure!(quote["funding_fee_sats"] == 2_240 && quote["lock_sats"] == 1_400_494);
    ensure!(quote["claim_fee_sats"] == 494 && quote["refund_fee_sats"] == 284);
    ensure!(quote["input_sats"] == coinbase.output[0].value.to_sat());
    ensure!(quote["change_sats"] == coinbase.output[0].value.to_sat() - 1_400_494 - 2_240);
    let script = hex::encode(coinbase.output[0].script_pubkey.as_bytes());
    for field in ["lock_script", "payout_script", "return_script", "change_script"] {
        let output = quote[field].as_str().context("missing quoted output")?;
        ensure!(output.starts_with("0020") && output.len() == 68 && output != script);
    }

    let id = quote["review_id"].as_str().context("missing review id")?;
    ensure!(id.len() == 64 && id != "00".repeat(32));
    Ok(id)
}

#[test]
#[ignore = "disconnected stock Core and prepared signer, key creation only"]
fn a_review_survives_reopen_without_authorizing_funding() -> Result<()> {
    let mut buyer = Client::new("payer")?;
    let mut seller = Client::new("payee")?;
    let bogus = "11".repeat(32);
    let create = json!({"op":"create","payments_sats":[150_000,250_000]});
    let issue = json!({"op":"issue"});
    buyer.refuse(json!({"op":"create","session":bogus}))?;
    buyer.refuse(json!({"op":"create","payments_sats":null}))?;
    buyer.refuse(create.clone())?;
    seller.refuse(json!({"op":"create"}))?;
    seller.refuse(json!({"op":"create","payments_sats":[]}))?;
    seller.refuse(json!({"op":"create","session":bogus,"payments_sats":[400_000]}))?;
    buyer.refuse(json!({"op":"destination","session":bogus}))?;
    seller.refuse(json!({"op":"issue","session":bogus}))?;
    ensure!(!buyer.home.join(".local").try_exists()? && !seller.home.join(".local").try_exists()?);

    let issued = seller.create(create.clone(), "issue")?;
    ensure!(issued.as_object().context("invoice reply")?.len() == 5);
    ensure!(issued["payments_sats"] == create["payments_sats"]);
    ensure!(issued.get("review_id").is_none());
    let (live, same) = seller.first(json!({"op":"issue","session":seller.session}))?;
    ensure!(same == issued && seller.finish(live, create.clone())?.is_none());
    seller.refuse(json!({"op":"issue","payments_sats":create["payments_sats"]}))?;
    seller.refuse(json!({"op":"issue", "payments_sats":[250_000,150_000]}))?;
    let destination = buyer.create(json!({"op":"create"}), "destination")?;
    ensure!(buyer.session != seller.session);
    buyer.refuse(issue.clone())?;
    buyer.refuse(json!({"op":"destination","session":seller.session}))?;
    buyer.relocate()?;
    seller.relocate()?;
    ensure!(seller.ok(issue.clone())? == issued);
    ensure!(buyer.ok(json!({"op":"destination"}))? == destination);
    for record in [
        "active",
        "record-seed",
        "record-channel",
        "record-payout",
        "record-seed/device/result-invoice",
        "record-seed/device/result-invoice-session",
    ] {
        seller.missing(record, issue.clone())?;
    }
    for record in ["record-source", "record-seed/device/result-destination"] {
        buyer.missing(record, json!({"op":"destination"}))?;
    }
    ensure!(seller.ok(issue.clone())? == issued);
    ensure!(buyer.ok(json!({"op":"destination"}))? == destination);
    let script = destination["script_pubkey"].as_str().context("missing script")?;
    let (chain, coinbase) = prefund(script)?;

    let query = json!({"op":"status","chain":chain});
    let waiting = seller.ok(query.clone())?;
    ensure!(waiting["state"] == "issued" && waiting["available_sats"] == 0);
    ensure!(waiting["invoice_id"] == issued["invoice_id"] && waiting.get("review_id").is_none());
    let mut stale = query.clone();
    stale["chain"]["tip"] = json!("00".repeat(32));
    seller.refuse(stale)?;

    let review = proposal(&chain, &issued, &coinbase);
    let mut wrong = review.clone();
    wrong["issuer"] = json!("00".repeat(33));
    buyer.refuse(wrong)?;
    let mut changed = review.clone();
    changed["invoice_id"] = json!("00".repeat(32));
    buyer.refuse(changed)?;
    let mut corrupt = review.clone();
    let mut data = hex::decode(issued["invoice"].as_str().context("invoice")?)?;
    data[0] ^= 1;
    corrupt["invoice"] = json!(hex::encode(data));
    buyer.refuse(corrupt)?;
    let quote = buyer.ok(review.clone())?;
    for record in ["record-channel", "record-return", "record-change"] {
        buyer.missing(record, review.clone())?;
    }
    ensure!(buyer.ok(review.clone())? == quote);
    let id = checked_review(&quote, &review, &coinbase, &[150_000, 250_000])?;
    buyer.refuse(json!({"op":"fund","chain":chain,"review_id":"00".repeat(32)}))?;
    buyer.refuse(json!({"op":"send","chain":chain,"review_id":id}))?;
    buyer.refuse(json!({"op":"refund","chain":chain,"review_id":id}))?;
    let status = buyer.ok(query)?;
    ensure!(status["state"] == "destination" && status["available_sats"] == 0);
    ensure!(status.get("review_id") == Some(&Value::Null) && status["invoice_id"].is_null());

    // Both locators work in this home. Neither a live pipe nor an existing
    // directory can be rebound to the other invoice.
    let original = seller.root()?;
    let other = seller.ok(create)?;
    let alternate = json!({"op":"issue","session":other["session"]});
    ensure!(seller.ok(alternate.clone())?["invoice_id"] != issued["invoice_id"]);
    let (live, same) = seller.first(json!({"op":"issue","session":seller.session}))?;
    ensure!(same == issued && seller.finish(live, alternate)?.is_none());
    let held = seller.home.join("held");
    fs::rename(&original, &held)?;
    let different = seller.root()?;
    fs::rename(&different, &original)?;
    seller.refuse(issue.clone())?;
    fs::rename(&original, different)?;
    fs::rename(held, original)?;
    ensure!(seller.ok(issue)? == issued);
    ensure!(buyer.funding_signatures.get() == 0 && seller.funding_signatures.get() == 0);
    fs::remove_dir_all(&buyer.home)?;
    fs::remove_dir_all(&seller.home)?;
    Ok(())
}

fn timed<T>(stage: &str, run: impl FnOnce() -> Result<T>) -> Result<T> {
    let start = Instant::now();
    let result = run().with_context(|| stage.to_owned())?;
    eprintln!("{stage} {:.9}s", start.elapsed().as_secs_f64());
    Ok(result)
}

fn signed(reply: &Value, source: &Coin) -> Result<Transaction> {
    let wire = reply["tx_hex"].as_str().context("missing transaction")?;
    let tx: Transaction = deserialize(&hex::decode(wire)?)?;
    ensure!(reply["txid"] == tx.compute_txid().to_string(), "wrong txid");
    ensure!(
        tx.input.len() == 1 && tx.input[0].previous_output == source.point,
        "wrong source"
    );
    Ok(tx)
}

fn output(tx: &Transaction, index: usize, script: &Value, sats: u64) -> Result<Coin> {
    let coin = Coin::at(tx, index)?;
    ensure!(
        coin.sats() == sats && *script == hex::encode(coin.output.script_pubkey.as_bytes()),
        "wrong destination or value"
    );
    Ok(coin)
}

fn load_branch(chain: &Value) -> Result<RegtestNode> {
    let blocks: Vec<String> = serde_json::from_value(chain["blocks"].clone())?;
    RegtestNode::import(Engine::Stock, &blocks)
}

#[test]
#[ignore = "disconnected stock Core, one slow funding signature and one fresh payment proof"]
fn a_single_signed_invoice_survives_the_payer_and_both_exit_branches() -> Result<()> {
    let mut buyer = Client::new("payer")?;
    let mut seller = Client::new("payee")?;
    let issued = seller.create(json!({"op":"create","payments_sats":[400_000]}), "issue")?;
    let invoice = &issued["invoice_id"];
    let destination = buyer.create(json!({"op":"create"}), "destination")?;
    let script = destination["script_pubkey"].as_str().context("missing script")?;
    let (chain, coinbase) = prefund(script)?;
    let source = Coin::at(&coinbase, 0)?;
    let review = proposal(&chain, &issued, &coinbase);
    let quote = buyer.ok(review.clone())?;
    let id = checked_review(&quote, &review, &coinbase, &[400_000])?;

    let first = timed("fund", || {
        buyer.ok(json!({"op":"fund","chain":chain,"review_id":id}))
    })?;
    let parent = signed(&first, &source)?;
    ensure!(parent.output.len() == 2);
    let lock = output(&parent, 0, &quote["lock_script"], 1_400_494)?;
    let change_sats = source.sats() - lock.sats() - 2_240;
    let change = output(&parent, 1, &quote["change_script"], change_sats)?;

    // Losing the reply must not require a fresh approval or signature.
    // Reopen the retained refund before retrying with the local id alone.
    let saved = buyer.status(&chain, &quote, "funding_unconfirmed", 0, None)?;
    ensure!(buyer.funding_signatures.get() == 1, "funding did not sign");
    buyer.missing(
        "record-seed/device/result-approval",
        json!({"op":"fund","chain":chain,"review_id":id}),
    )?;
    buyer.relocate()?;
    let retry = timed("fund retry", || {
        buyer.ok(json!({"op":"fund","chain":chain,"review_id":saved["review_id"]}))
    })?;
    ensure!(first == retry, "signed funding bytes changed");
    ensure!(buyer.funding_signatures.get() == 1, "retry signed again");

    let node = load_branch(&chain)?;
    let at = node.height()? + 1;
    node.broadcast_and_mine(&parent, at, 2_240)?;
    ensure!(!node.unspent(&source)? && node.unspent(&lock)? && node.unspent(&change)?);
    let funded = branch(&node)?;
    buyer.status(&funded, &quote, "funded", 0, Some(11))?;
    buyer.refuse(json!({"op":"refund","chain":funded,"review_id":id}))?;

    // The issuer has been offline since issue. Wait for the payer to exit
    // before delivering the sealed packet. No payer call until settlement.
    let sent = timed("sealed send", || {
        buyer.ok(json!({"op":"send","chain":funded,"review_id":id}))
    })?;
    ensure!(sent["invoice_id"] == *invoice && sent.get("review_id").is_none());
    let packet = sent["packet"].as_str().context("missing packet")?;
    ensure!(packet.len() == 2 * 401_128);
    let mut accepted = timed("accept", || {
        seller.ok(json!({"op":"accept","chain":funded,"invoice_id":invoice,"packet":packet}))
    })?;
    eprintln!("sealed bytes {}", packet.len() / 2);
    drop(sent);
    seller.relocate()?;
    let channel = seller.root()?.join("record-channel");
    fs::rename(&channel, seller.home.join("offline-channel"))?;
    seller.refuse(json!({"op":"issue"}))?;
    accepted["op"] = json!("status");
    let reopened = seller.status(&funded, &quote, "claim_ready", 0, Some(11))?;
    ensure!(accepted == reopened, "accepted claim did not survive restart");
    let claim = timed("claim", || {
        seller.ok(json!({"op":"claim","chain":funded,"invoice_id":invoice}))
    })?;
    let close = signed(&claim, &lock)?;
    ensure!(close.output.len() == 3);
    let payout = output(&close, 0, &quote["payout_script"], 400_000)?;
    let remainder = output(&close, 1, &quote["return_script"], 1_000_000)?;
    ensure!(close.output[2].value.to_sat() == 0 && close.output[2].script_pubkey.is_op_return());
    let paid = timed("claim confirmation and payee reopen", || {
        node.broadcast_and_mine(&close, at + 1, 494)?;
        let paid = branch(&node)?;
        seller.status(&paid, &quote, "paid", payout.sats(), None)?;
        Ok(paid)
    })?;
    ensure!(!node.unspent(&lock)? && node.unspent(&payout)? && node.unspent(&remainder)?);
    ensure!(!channel.try_exists()?, "claim replaced the channel signer");
    buyer.status(&paid, &quote, "lock_spent", 0, None)?;
    buyer.refuse(json!({"op":"refund","chain":paid,"review_id":id}))?;

    // Observe the actual invalidation, then use only its confirmed prefix
    // for the competing branch. Do not remine the disconnected mempool claim.
    node.check_rollback(at + 1, |short| {
        let rolled = branch(short)?;
        ensure!(rolled == funded, "changed funding prefix");
        ensure!(short.unspent(&lock)? && !short.unspent(&payout)?);
        seller.status(&rolled, &quote, "claim_ready", 0, Some(11))?;
        buyer.status(&rolled, &quote, "funded", 0, Some(11))?;
        Ok(())
    })?;
    node.stop()?;
    let node = load_branch(&funded)?;
    node.mine_empty(11)?;
    let mature = branch(&node)?;
    buyer.status(&mature, &quote, "refund_ready", 0, Some(0))?;
    seller.status(&mature, &quote, "refund_race", 0, Some(0))?;
    seller.refuse(json!({"op":"claim","chain":mature,"invoice_id":invoice}))?;
    let refund = timed("refund", || {
        buyer.ok(json!({"op":"refund","chain":mature,"review_id":id}))
    })?;
    let returned = signed(&refund, &lock)?;
    ensure!(returned.input[0].sequence.0 == 12 && returned.output.len() == 1);
    let recovered = output(&returned, 0, &quote["return_script"], lock.sats() - 284)?;
    let refunded = timed("refund confirmation and payer reopen", || {
        node.broadcast_and_mine(&returned, at + 12, 284)?;
        let refunded = branch(&node)?;
        buyer.status(&refunded, &quote, "refunded", recovered.sats(), None)?;
        Ok(refunded)
    })?;
    seller.status(&refunded, &quote, "lock_spent", 0, None)?;
    seller.refuse(json!({"op":"claim","chain":refunded,"invoice_id":invoice}))?;
    ensure!(node.unspent(&recovered)? && node.unspent(&change)? && !node.unspent(&lock)?);
    ensure!(!node.unspent(&payout)? && !node.unspent(&remainder)?);
    node.check_rollback(at + 12, |short| {
        let rolled = branch(short)?;
        ensure!(rolled == mature && !short.unspent(&recovered)? && short.unspent(&lock)?);
        buyer.status(&rolled, &quote, "refund_ready", 0, Some(0))?;
        seller.status(&rolled, &quote, "refund_race", 0, Some(0))?;
        Ok(())
    })?;
    ensure!(node.unspent(&recovered)? && !node.unspent(&payout)?);
    node.stop()?;
    ensure!(buyer.funding_signatures.get() == 1 && seller.funding_signatures.get() == 0);
    eprintln!(
        "funding signatures 1, funding at {at} {} vB, claim {} vB {} sats, refund {} vB {} sats",
        parent.vsize(),
        close.vsize(),
        payout.sats(),
        returned.vsize(),
        recovered.sats()
    );
    fs::remove_dir_all(&buyer.home)?;
    fs::remove_dir_all(&seller.home)?;
    Ok(())
}
