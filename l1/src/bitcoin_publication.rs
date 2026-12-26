//! A single ord envelope, its exact taproot commit output and reviewed script-path reveal.
use crate::bitcoin_types::Command;
use crate::{
    bitcoin_inventory::{hash, id, number, text},
    bitcoin_machine::Host,
    bitcoin_read::{Failure, Result},
    bitcoin_transaction::*,
    bitcoin_types::Outpoint,
    bitcoin_wire,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
fn push(script: &mut Vec<u8>, data: &[u8]) {
    match data.len() {
        0..=75 => script.push(data.len() as u8),
        76..=255 => script.extend([76, data.len() as u8]),
        _ => {
            script.push(77);
            script.extend((data.len() as u16).to_le_bytes());
        }
    }
    script.extend(data);
}
fn mime(s: &str) -> bool {
    let (kind, params) = s.split_once(';').map_or((s, None), |(k, p)| (k, Some(p)));
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+.^_`|~-".contains(&b))
    };
    s.len() <= 520
        && kind
            .split_once('/')
            .is_some_and(|(a, b)| token(a) && token(b))
        && params.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| (32..=126).contains(&b)))
}
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct RevealPlan<'a> {
    network: &'a Value,
    #[serde(rename = "walletPK")]
    wallet_pk: &'a Value,
    operation_id: &'a str,
    data_hex: &'a str,
    data_hash: String,
    bytes: usize,
    content_type: &'a str,
    recipient_address: &'a str,
    recipient_script: String,
    postage_sats: u64,
    fee_rate: &'a Value,
    funding_address: String,
    funding_script: String,
    funding_amount_sats: u64,
    reveal_fee_sats: u64,
    vbytes: usize,
}
pub(crate) struct Reveal<'a> {
    plan: RevealPlan<'a>,
    script: Vec<u8>,
    control: Vec<u8>,
    key: Vec<u8>,
}
async fn prepare<'a>(h: &Host, a: &'a Value, p: &'a Value) -> Result<Reveal<'a>> {
    let rate = p["feeRate"]
        .as_f64()
        .filter(|n| *n > 0.)
        .ok_or_else(|| Failure::new("invalid bitcoin inscription fee rate"))?;
    let floor = crate::bitcoin_discovery::dust_minimum("tr")?;
    let postage = p
        .get("postageSats")
        .map(number)
        .unwrap_or(Some(floor))
        .filter(|n| (floor..=MAX_SATS).contains(n))
        .ok_or_else(|| Failure::new("invalid bitcoin inscription postage"))?;
    require(
        id(&p["operationId"]),
        "invalid bitcoin inscription operation id",
    )?;
    let data = if p["dataHex"] == "" {
        Vec::new()
    } else {
        bytes(
            &p["dataHex"],
            MAX_WEIGHT,
            "invalid bitcoin inscription payload",
        )?
    };
    let content = text(&p["contentType"]);
    #[cfg(target_arch = "wasm32")]
    let content = &serde_json::from_str::<String>(&format!("\"{content}\""))
        .map_err(|_| Failure::new("invalid bitcoin inscription content type"))?;
    require(mime(content), "invalid bitcoin inscription content type")?;
    let key = h.call("publicKey", json!([p["operationId"]])).await;
    let key = bytes(&key, 33, "invalid bitcoin inscription reveal key")?;
    require(
        key.len() == 33 && k256::PublicKey::from_sec1_bytes(&key).is_ok(),
        "invalid bitcoin inscription reveal key",
    )?;
    let key = key[1..].to_vec();
    let mut script = Vec::new();
    push(&mut script, &key);
    script.extend([0xac, 0, 0x63]);
    push(&mut script, b"ord");
    push(&mut script, &[1]);
    push(&mut script, content.as_bytes());
    script.push(0);
    for part in data.chunks(520) {
        push(&mut script, part)
    }
    script.push(0x68);
    require(
        p["recipientAddress"]
            .as_str()
            .is_some_and(|s| s.len() <= 90),
        "explicit bitcoin inscription recipient required",
    )?;
    let network = text(&a["network"]);
    let dest = crate::bitcoin_address::destination(network, text(&p["recipientAddress"]))?;
    require(
        dest.kind == "tr",
        "bitcoin inscription recipient must be taproot",
    )?;
    let (funding_script, control) = script_commit(&script)?;
    let address = crate::bitcoin_address::encode(network, &funding_script)?;
    let w = weight(
        1,
        &[34],
        1 + 65 + compact(script.len()).len() + script.len() + 1 + control.len(),
    );
    require(
        w <= MAX_WEIGHT,
        "bitcoin inscription reveal exceeds relay weight",
    )?;
    let vbytes = w.div_ceil(4);
    let fee = (vbytes as f64 * rate).ceil();
    require(
        fee <= (MAX_SATS - postage) as f64,
        "invalid bitcoin inscription funding amount",
    )?;
    Ok(Reveal {
        script,
        control,
        key,
        plan: RevealPlan {
            network: &a["network"],
            wallet_pk: &a["walletPK"],
            operation_id: text(&p["operationId"]),
            data_hex: text(&p["dataHex"]),
            data_hash: hex(&Sha256::digest(&data)),
            bytes: data.len(),
            content_type: text(&p["contentType"]),
            recipient_address: text(&p["recipientAddress"]),
            recipient_script: dest.script,
            postage_sats: postage,
            fee_rate: &p["feeRate"],
            funding_address: address,
            funding_script,
            funding_amount_sats: postage + fee as u64,
            reveal_fee_sats: fee as u64,
            vbytes,
        },
    })
}
pub(crate) async fn reviewed<'a>(h: &Host, owner: &'a Value, p: &'a Value) -> Result<Reveal<'a>> {
    require(p.is_object(), "bitcoin inscription review required")?;
    let reveal = prepare(h, owner, p).await?;
    require(
        &json!(reveal.plan) == p,
        "bitcoin inscription review changed",
    )?;
    Ok(reveal)
}
impl Reveal<'_> {
    pub fn funding(&self, txid: &Value, raw: &Value) -> Result<Value> {
        require(
            hash(txid),
            "invalid bitcoin inscription funding transaction",
        )?;
        let wire = bytes(
            raw,
            4_000_000,
            "invalid bitcoin inscription funding transaction",
        )?;
        let tx = bitcoin_wire::transaction(&wire, false).map_err(Failure::new)?;
        require(
            tx.txid() == text(txid),
            "bitcoin inscription funding transaction id mismatch",
        )?;
        let mut matches = tx.outputs.iter().enumerate().filter(|(_, (n, s))| {
            *n == self.plan.funding_amount_sats && hex(s) == self.plan.funding_script
        });
        let index = matches
            .next()
            .map(|(i, _)| i)
            .filter(|_| matches.next().is_none())
            .ok_or_else(|| {
                Failure::new("bitcoin inscription funding output is missing or ambiguous")
            })?;
        Ok(
            json!({"txid":txid,"outputIndex":index,"valueSats":self.plan.funding_amount_sats,"script":self.plan.funding_script}),
        )
    }
    pub async fn authenticate(
        self,
        h: &Host,
        source: &Value,
        signed: Option<&Value>,
    ) -> Result<SignedTx> {
        let plan = &self.plan;
        let point = Outpoint::parse(source)
            .filter(|_| {
                source["valueSats"] == plan.funding_amount_sats
                    && source["script"] == plan.funding_script
            })
            .ok_or_else(|| Failure::new("bitcoin inscription funding output mismatch"))?;
        let tx = Template::new(
            [(
                &point,
                plan.funding_script.as_str(),
                plan.funding_amount_sats,
            )],
            [(plan.postage_sats, plan.recipient_script.as_str())],
            Some((self.script, self.control, self.key)),
        )?;
        let wire = match signed {
            Some(raw) => bytes(raw, MAX_WEIGHT, "invalid bitcoin inscription transaction")?,
            None => tx.sign(h, [plan.operation_id]).await?,
        };
        Ok(SignedTx {
            txid: tx.verify(&wire, plan.vbytes, plan.reveal_fee_sats)?,
            hex: hex(&wire),
        })
    }
}
pub async fn run(h: &Host, cmd: Command, a: &Value) -> Result<Value> {
    let p = &a["plan"];
    if cmd == Command::RevealPrepare {
        require(p.is_object(), "bitcoin inscription review required")?;
        return Ok(json!(prepare(h, a, p).await?.plan));
    }
    let reveal = reviewed(h, a, p).await?;
    if cmd == Command::RevealFunding {
        return reveal.funding(&a["txid"], &a["hex"]);
    }
    let signed = (cmd == Command::RevealVerify).then_some(&a["hex"]);
    let tx = reveal.authenticate(h, &a["source"], signed).await?;
    Ok(
        json!({"hex":tx.hex,"txid":tx.txid,"inscriptionId":format!("{}i0",tx.txid),"vbytes":p["vbytes"],"feeSats":p["revealFeeSats"],"dataHex":p["dataHex"],"dataHash":p["dataHash"]}),
    )
}
