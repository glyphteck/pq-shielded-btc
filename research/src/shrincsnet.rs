//! Offline checks of Hashstone and two earlier SHRINCSnet profiles.
//! A checkpoint authenticates the selected block data. It does not replace a
//! signet node, establish finality or check an application inside a carrier.
use crate::p2mr::{CONTEXT, CONTROL, message, verify_leaf};
use anyhow::{Context, Result, bail, ensure};
use bdk_wallet::{
    p2mr::{self, MrKey},
    shrincs::{SignatureKind, scheme},
};
use bitcoin::{
    Block, BlockHash, OutPoint, Script, TapLeafHash, Transaction, TxOut,
    consensus::deserialize,
    hashes::Hash as _,
    script::Instruction,
    taproot::{LeafVersion, TapNodeHash},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    funding: String,
    blocks: Vec<String>,
}

fn check_block(block: &Block, h: u64) -> Result<()> {
    ensure!(
        block.bip34_block_height()? == h
            && block.check_merkle_root()
            && block.check_witness_commitment(),
        "wrong block at {h}"
    );
    Ok(())
}

impl Sample {
    // Consecutive headers must link and every segment must end at a pin.
    fn checked(self, segments: &[(u64, u64, &str)]) -> Result<(Transaction, Vec<Block>)> {
        let mut blocks = self.blocks.into_iter();
        let mut checked = vec![];
        for &(start, end, checkpoint) in segments {
            let mut previous = None;
            for h in start..=end {
                let raw = blocks.next().context("incomplete checkpoint")?;
                let block: Block = deserialize(&hex::decode(raw)?)?;
                check_block(&block, h)?;
                if let Some(hash) = previous {
                    ensure!(block.header.prev_blockhash == hash, "detached block at {h}");
                }
                previous = Some(block.block_hash());
                checked.push(block);
            }
            ensure!(
                previous == Some(checkpoint.parse::<BlockHash>()?),
                "wrong signet checkpoint"
            );
        }
        ensure!(blocks.next().is_none(), "unexpected signet blocks");
        Ok((deserialize(&hex::decode(self.funding)?)?, checked))
    }
}

fn child(block: &Block, parent: &Transaction, vout: u32) -> Result<(Transaction, TxOut)> {
    let point = OutPoint::new(parent.compute_txid(), vout);
    let mut found = block
        .txdata
        .iter()
        .filter(|tx| tx.input.len() == 1 && tx.input[0].previous_output == point);
    let tx = found.next().context("missing signet spend")?;
    ensure!(found.next().is_none() && tx.input[0].script_sig.is_empty());
    let prev = parent
        .output
        .get(tx.input[0].previous_output.vout as usize)
        .context("missing coin")?;
    Ok((tx.clone(), prev.clone()))
}

// Each selected spend has exactly one input from the previous transaction.
fn fee(tx: &Transaction, prev: &TxOut) -> Result<u64> {
    tx.output.iter().try_fold(prev.value.to_sat(), |left, out| {
        left.checked_sub(out.value.to_sat())
            .context("output value exceeds input")
    })
}

/// The selected public examples each spend one P2MR input with one sibling.
/// The local wallet uses the same leaf and signature rules at depth zero.
pub fn verify_hashstone_sample(tx: &Transaction, prev: &TxOut) -> Result<()> {
    let hash = verify_leaf(tx, std::slice::from_ref(prev))?;
    let control = &tx.input[0].witness[2];
    ensure!(control.len() == 33 && control[0] == CONTROL);
    let sibling = TapNodeHash::from_byte_array(control[1..].try_into()?);
    let root = TapNodeHash::from_node_hashes(hash.into(), sibling);
    ensure!(
        prev.script_pubkey.as_bytes() == glyphteck_payments::p2mr(root.to_byte_array()),
        "wrong Hashstone root"
    );
    Ok(())
}

fn hashstone() -> Result<()> {
    let block: Block = deserialize(include_bytes!("../fixtures/hashstone-119.bin"))?;
    check_block(&block, 119)?;
    ensure!(
        block.block_hash()
            == "00000082f1ef170cfe96e0c6514ccfb840b658247feafce0a4539e90bb3c8010"
                .parse::<BlockHash>()?,
        "wrong Hashstone checkpoint"
    );
    let funding = block.txdata.get(1).context("missing funding transaction")?;
    let (tx, prev) = child(&block, funding, 2)?;
    verify_hashstone_sample(&tx, &prev)?;
    let sig = &tx.input[0].witness[0];
    ensure!(sig.len() == shrincs_draft::params::SF_SIGNATURE_SIZE_MIN && sig[0] == 0xfe);
    println!(
        "height 119   {}   Hashstone stateful   {} signature bytes   {} vB   {} test sats",
        tx.compute_txid(),
        sig.len(),
        tx.vsize(),
        fee(&tx, &prev)?
    );
    Ok(())
}

fn typed() -> Result<()> {
    let sample: Sample = serde_json::from_slice(include_bytes!("../fixtures/shrincsnet.json"))?;
    let (mut parent, blocks) = sample.checked(&[(
        6664,
        6665,
        "00000148e592e1881af74ceee0fe01d2e26352f27fdb15fccc6e94564b80af79",
    )])?;
    for block in blocks {
        let h = block.bip34_block_height()?;
        let (tx, prev) = child(&block, &parent, if h == 6664 { 0 } else { 31 })?;
        let paid = fee(&tx, &prev)?;
        let verified = p2mr::verify_p2mr_input(&tx, 0, &[prev])?;
        ensure!(
            verified.leaf.is_single()
                && matches!(verified.leaf.keys(), [MrKey::Shrincs(_)])
                && verified.signed == [true]
        );
        let path = match (h, verified.shrincs_signatures.as_slice()) {
            (6664, [(_, SignatureKind::Stateful { .. })]) => "stateful",
            (6665, [(_, SignatureKind::Stateless)]) => "stateless",
            _ => bail!("unexpected typed signet spend"),
        };
        println!(
            "height {h}   {}   typed {path}   {} signature stack bytes   {} vB   {paid} test sats",
            tx.compute_txid(),
            tx.input[0].witness[0].len(),
            tx.vsize()
        );
        parent = tx;
    }
    Ok(())
}

// These public carriers use a 48-byte key, OP_CHECKSHRINCS, then an
// unexecuted data branch. Accept only that script, one sibling and no annex.
fn carrier(tx: &Transaction, prev: TxOut) -> Result<Vec<u8>> {
    const CHECKSHRINCS: u8 = 0xd2;
    let w = &tx.input[0].witness;
    ensure!(w.len() == 3 && w[2].len() == 33 && w[2][0] == 0xc1);
    let raw = &w[1];
    ensure!(
        raw.len() > 53
            && raw[0] == 48
            && raw[49..52] == [CHECKSHRINCS, 0, 0x63]
            && raw.last() == Some(&0x68),
        "unexpected carrier"
    );
    let leaf = Script::from_bytes(raw);
    let hash = TapLeafHash::from_script(leaf, LeafVersion::TapScript);
    let sibling = TapNodeHash::from_byte_array(w[2][1..].try_into()?);
    let root = TapNodeHash::from_node_hashes(hash.into(), sibling);
    ensure!(prev.script_pubkey.as_bytes() == glyphteck_payments::p2mr(root.to_byte_array()));
    let msg = message(tx, &[prev], hash)?;
    let key = &raw[1..49];
    let pk = scheme::PublicKey::from_slice(key)?;
    ensure!(
        scheme::verify(&msg, &w[0], CONTEXT, &pk),
        "signet library rejected carrier"
    );
    ensure!(
        shrincs_draft::verify(&msg, &w[0], CONTEXT, key.try_into()?),
        "draft library rejected carrier"
    );
    let mut data = vec![];
    for item in Script::from_bytes(&raw[52..raw.len() - 1]).instructions_minimal() {
        let Instruction::PushBytes(push) = item? else {
            bail!("expected a data push")
        };
        ensure!((1..=520).contains(&push.len()));
        data.extend_from_slice(push.as_bytes());
    }
    ensure!(data.starts_with(b"btc"));
    Ok(data)
}

fn hashcover() -> Result<()> {
    let sample: Sample = serde_json::from_slice(include_bytes!("../fixtures/hashcover.json"))?;
    // Height 8193 spends the output from 8042. The intervening headers
    // are deliberately omitted. Its block has its own checkpoint.
    let (mut parent, blocks) = sample.checked(&[
        (
            8038,
            8042,
            "00000201a00ce5f56e6f7738efc59647f34ffbac93be875a2adf15c9901c5559",
        ),
        (
            8193,
            8193,
            "000003777821a6d36b3d5ca88e76751b230e006e06c23313c52a1f59eb9d91b6",
        ),
    ])?;
    let mut comparison = None;
    for block in blocks {
        let h = block.bip34_block_height()?;
        if block.txdata.len() == 1 {
            ensure!(h == 8041);
            continue;
        }
        let (tx, prev) = child(&block, &parent, 0)?;
        let sig = &tx.input[0].witness;
        let paid = fee(&tx, &prev)?;
        let data = carrier(&tx, prev)?;
        let path = if sig[0][0] == 0xff {
            "stateless"
        } else {
            "stateful"
        };
        // These two checkpoints carry the very same application bytes.
        // This comparison only measures these transactions' on-chain cost.
        if h == 8039 {
            comparison = Some(data.clone());
        } else if h == 8042 {
            ensure!(
                comparison.as_ref() == Some(&data),
                "different comparison payloads"
            );
        }
        let digest = hex::encode(Sha256::digest(&data));
        println!(
            "height {h}   {}   HashCover {path}   {} signature bytes   {} data bytes   {} vB   {paid} test sats   payload sha256 {digest}",
            tx.compute_txid(),
            sig[0].len(),
            data.len(),
            tx.vsize()
        );
        parent = tx;
    }
    Ok(())
}

pub fn read() -> Result<()> {
    hashstone()?;
    println!("archived chain before the Hashstone restart");
    typed()?;
    hashcover()
}

#[cfg(test)]
mod tests {
    #[test]
    fn read_current_and_archived_spends() {
        super::read().unwrap();
    }
}
