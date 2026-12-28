//! Compare one fresh key per coin using the same descriptor and node.
//! A live decision log is required before using the first stateful leaf.
//! Cloning or rolling back both the log and seed is outside this demo.
use super::{Choice, Key, verify_choice};
use crate::chain::{RATE, mine};
use anyhow::{Result, ensure};
use bitcoin::{
    Address, Amount, Network, ScriptBuf, Transaction, TxOut,
    blockdata::constants::COINBASE_MATURITY,
    consensus::{deserialize, serialize},
};
use glyphteck_delivery::recovery::{Backup, Store};
use glyphteck_regtest::{Coin, Engine, RegtestNode, spending};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use shrincs_draft::params;
use zeroize::Zeroizing;

const CASES: [Choice; 2] = [Choice::Stateless, Choice::FirstLeaf];

fn seed() -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(vec![0; params::SEED_SIZE]);
    OsRng.try_fill_bytes(&mut bytes)?;
    Ok(bytes)
}

fn script(wallet: &Backup) -> Result<ScriptBuf> {
    let recovered = wallet.reopen()?.recover()?;
    let key = Key::from_seed(recovered.as_slice().try_into()?)?;
    Ok(ScriptBuf::from_bytes(glyphteck_payments::p2mr(key.root())))
}

fn pay(
    wallet: &Backup,
    source: &Coin,
    destination: ScriptBuf,
    choice: Choice,
) -> Result<Transaction> {
    ensure!(destination != source.output.script_pubkey);
    let mut tx = spending(
        source.point,
        vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: destination,
        }],
    );
    let fee = choice.vbytes(&tx) * RATE;
    ensure!(source.sats() > fee);
    tx.output[0].value = Amount::from_sat(source.sats() - fee);

    // Bind the mode, the entire non-witness transaction and the coin's
    // amount and script. Publication and restart can only return these bytes.
    let mut intent = b"glyphteck/regtest/hashstone-personal/v1\0".to_vec();
    intent.push(u8::from(choice == Choice::FirstLeaf));
    intent.extend(serialize(&source.output));
    intent.extend(serialize(&tx));
    let spent = std::slice::from_ref(&source.output);
    let signed = wallet.reopen()?.decide(&intent, |secret| {
        let key = Key::from_seed(secret.try_into()?)?;
        key.authorize(&mut tx, spent, choice)?;
        Ok(serialize(&tx))
    })?;
    let actual: Transaction = deserialize(&signed)?;
    ensure!(actual.compute_txid() == tx.compute_txid());
    verify_choice(&actual, spent, choice)?;
    ensure!(actual.vsize() as u64 * RATE == fee);
    Ok(actual)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureRound {
    blocks: Vec<String>,
}

impl SignatureRound {
    pub fn create(store: &Store) -> Result<Self> {
        let mut addresses = Vec::new();
        for i in 0..CASES.len() {
            let account = store.record(&format!("key-{i}"), seed)?;
            let lock = script(&account)?;
            addresses.push(Address::from_script(&lock, Network::Regtest)?);
        }
        let node = RegtestNode::matured(Engine::Proof, store, &addresses)?;
        for (i, choice) in CASES.into_iter().enumerate() {
            let source = Coin::at(&node.block(u32::try_from(i + 1)?)?.txdata[0], 0)?;
            let destination = script(&store.record(&format!("receive-{i}"), seed)?)?;
            let open = || store.existing(&format!("key-{i}"));
            let tx = pay(&open()?, &source, destination.clone(), choice)?;
            ensure!(pay(&open()?, &source, destination, choice)? == tx);
            let changed = script(&store.record(&format!("changed-{i}"), seed)?)?;
            ensure!(pay(&open()?, &source, changed, choice).is_err());
            mine(&node, &tx, node.height()? + 1, RATE * tx.vsize() as u64)?;
        }
        let blocks = node.blocks(node.height()?)?;
        node.stop()?;
        Ok(Self { blocks })
    }

    pub fn replay(&self) -> Result<()> {
        let mature = COINBASE_MATURITY + u32::try_from(CASES.len())?;
        ensure!(self.blocks.len() == mature as usize + CASES.len());
        let node = RegtestNode::import(Engine::Proof, &self.blocks)?;
        let mut scripts = std::collections::HashSet::new();
        let mut coins = Vec::new();
        for height in 1..=mature {
            ensure!(node.block(height)?.txdata.len() == 1);
        }
        for (i, choice) in CASES.into_iter().enumerate() {
            let height = u32::try_from(i + 1)?;
            let source = Coin::at(&node.block(height)?.txdata[0], 0)?;
            let block = node.block(mature + height)?;
            ensure!(block.txdata.len() == 2);
            let tx = &block.txdata[1];
            ensure!(tx.input.len() == 1 && tx.input[0].previous_output == source.point);
            ensure!(tx.output.len() == 1);
            let dest = Coin::at(tx, 0)?;
            ensure!(
                dest.output.script_pubkey.len() == 34
                    && dest
                        .output
                        .script_pubkey
                        .as_bytes()
                        .starts_with(&[0x52, 32])
            );
            ensure!(scripts.insert(source.output.script_pubkey.clone()));
            ensure!(scripts.insert(dest.output.script_pubkey.clone()));
            let spent = std::slice::from_ref(&source.output);
            verify_choice(tx, spent, choice)?;
            ensure!(verify_choice(tx, spent, CASES[1 - i]).is_err());
            let size = choice.vbytes(tx);
            let fee = RATE * size;
            ensure!(
                size == tx.vsize() as u64 && source.sats().checked_sub(dest.sats()) == Some(fee)
            );
            ensure!(!node.unspent(&source)? && node.unspent(&dest)?);
            coins.push((source, dest));
            println!(
                "{choice:?}  {} signature bytes  {size} vB  {fee} sats",
                tx.input[0].witness[0].len()
            );
        }
        node.check_rollback(mature + 1, |branch| {
            for (before, after) in &coins {
                ensure!(branch.unspent(before)? && !branch.unspent(after)?);
            }
            Ok(())
        })?;
        for (before, after) in coins {
            ensure!(!node.unspent(&before)? && node.unspent(&after)?);
        }
        node.stop()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_leaf_survives_reopen_and_refuses_another_decision() -> Result<()> {
        let wallet = Backup::new(&seed()?)?;
        let recipient = Backup::new(&seed()?)?;
        let coin = Coin {
            point: bitcoin::OutPoint::null(),
            output: TxOut {
                value: Amount::from_sat(80_000),
                script_pubkey: script(&wallet)?,
            },
        };
        let send = |mode| pay(&wallet, &coin, script(&recipient)?, mode);
        let signed = send(Choice::FirstLeaf)?;
        ensure!(signed == send(Choice::FirstLeaf)?);
        ensure!(send(Choice::Stateless).is_err());
        ensure!(super::super::verify_owner(&signed, &[coin.output]).is_err());
        Ok(())
    }
}
