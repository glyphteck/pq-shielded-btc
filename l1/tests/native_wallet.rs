#![cfg(not(target_arch = "wasm32"))]

#[path = "native_wallet/esplora.rs"]
mod esplora;
#[path = "../examples/offline/mod.rs"]
mod offline;

use bitcoin::{consensus::deserialize, Network, Transaction};
use glyphteck_bitcoin::{
    bitcoin_data::Filters,
    bitcoin_read::{Phase, Read, Selector},
    wallet::{Funding, Outpoint, Result, Review, State, Wallet},
};
use offline::{Memory, Offline};

struct Fixture {
    storage: Memory,
    chain: Offline,
    id: String,
    destination: String,
    point: Outpoint,
}

fn open<'a>(storage: &'a mut Memory, chain: &'a mut Offline) -> Result<Wallet<'a>> {
    Wallet::open(
        &[7; 32],
        glyphteck_bitcoin::DEFAULT_APPLICATION,
        "local-test",
        Network::Regtest,
        storage,
        chain,
    )
}

impl Fixture {
    fn funded() -> Result<Self> {
        let mut storage = Memory::default();
        let mut chain = Offline::default();
        let mut wallet = open(&mut storage, &mut chain)?;
        let id = wallet.create("local")?.id;
        let source = wallet.address(&id)?;
        let destination = wallet.address(&id)?.address;
        assert!(source.address.starts_with("bcrt1p"));
        assert_ne!(source.address, destination);
        drop(wallet);
        chain.fund(&source, 100_000);
        let mut wallet = open(&mut storage, &mut chain)?;
        assert_eq!(wallet.wallets()?[0].id, id);
        let mut coins = wallet.utxos(&id)?;
        assert_eq!(coins.len(), 1);
        let coin = coins.remove(0);
        assert!(coin.spendable_as_bitcoin);
        Ok(Self {
            storage,
            chain,
            id,
            destination,
            point: coin.point,
        })
    }

    fn prepare(&mut self) -> Result<Review> {
        let mut wallet = open(&mut self.storage, &mut self.chain)?;
        wallet.prepare_payment(
            &self.id,
            [0x34; 16],
            funding(&self.point),
            &self.destination,
            10_000,
        )
    }
}

fn funding(point: &Outpoint) -> Funding<'_> {
    Funding {
        outpoints: std::slice::from_ref(point),
        sats_per_vbyte: 2.0,
        max_fee_sats: 2_000,
    }
}

#[test]
fn repeated_payment_reference_cannot_replace_or_reopen_a_reservation() -> Result<()> {
    let mut f = Fixture::funded()?;
    let review = f.prepare()?;
    let id = &review.terms().operation_id;
    assert_eq!(id, &"34".repeat(16));
    let mut wallet = open(&mut f.storage, &mut f.chain)?;
    for amount in [10_000, 9_999] {
        let result = wallet.prepare_payment(
            &f.id,
            [0x34; 16],
            funding(&f.point),
            &f.destination,
            amount,
        );
        assert_eq!(result.err().unwrap().code(), Some("bitcoin/operation"));
    }
    assert_eq!(wallet.operations()?.len(), 1);
    assert_eq!(wallet.operation(id)?.review.terms().amount_sats, 10_000);
    assert_eq!(wallet.cancel(id)?.state, State::Cancelled);
    let reused = wallet.prepare_payment(
        &f.id,
        [0x34; 16],
        funding(&f.point),
        &f.destination,
        10_000,
    );
    assert_eq!(reused.err().unwrap().code(), Some("bitcoin/operation"));
    let next = wallet.prepare_payment(
        &f.id,
        [0x35; 16],
        funding(&f.point),
        &f.destination,
        10_000,
    )?;
    assert_ne!(&next.terms().operation_id, id);
    assert_eq!(wallet.operations()?.len(), 2);
    drop(wallet);
    assert!(f.chain.attempts.is_empty());
    Ok(())
}

#[test]
fn reopened_wallet_relays_only_the_original_signed_bytes() -> Result<()> {
    let mut f = Fixture::funded()?;
    let review = f.prepare()?;
    let id = &review.terms().operation_id;
    assert_eq!(review.terms().inputs[0].point, f.point);
    assert_eq!(review.terms().amount_sats, 10_000);
    assert!(f.chain.attempts.is_empty());
    f.chain.interrupted = true;
    {
        let mut wallet = open(&mut f.storage, &mut f.chain)?;
        assert!(wallet.send(&review).is_err());
        let pending = wallet.operation(id)?;
        assert_eq!(pending.state, State::Pending);
        assert!(!pending.receipt.unwrap().confirmed);
        assert!(wallet.cancel(id).is_err());
    }
    assert_eq!(f.chain.attempts.len(), 1);
    f.chain.interrupted = false;
    f.chain.lose_reply = true;
    {
        let mut reopened = open(&mut f.storage, &mut f.chain)?;
        let saved = reopened.operations()?.remove(0);
        let accepted = reopened.resume(&saved.operation_id)?;
        assert_eq!(accepted.state, State::Pending);
        assert_eq!(reopened.send(&saved.review)?.state, State::Pending);
    }
    assert_eq!(f.chain.attempts.len(), 2);
    assert_eq!(f.chain.attempts[0], f.chain.attempts[1]);
    let tx: Transaction = deserialize(&f.chain.attempts[0]).unwrap();
    assert_eq!(tx.output[0].value.to_sat(), 10_000);
    assert_eq!(tx.input[0].witness.len(), 1);
    f.chain.confirmed = true;
    let confirmed = open(&mut f.storage, &mut f.chain)?.resume(id)?;
    assert_eq!(confirmed.state, State::Confirmed);
    let receipt = confirmed.receipt.unwrap();
    assert!(receipt.confirmed);
    assert_eq!(receipt.txid, tx.compute_txid().to_string());
    assert_eq!(f.chain.attempts.len(), 2);
    Ok(())
}

#[test]
fn operation_ids_cannot_cross_networks_even_during_local_cancellation() -> Result<()> {
    let mut f = Fixture::funded()?;
    let review = f.prepare()?;
    let id = &review.terms().operation_id;
    {
        let mut main = Wallet::open(
            &[7; 32],
            glyphteck_bitcoin::DEFAULT_APPLICATION,
            "local-test",
            Network::Bitcoin,
            &mut f.storage,
            &mut f.chain,
        )?;
        assert!(main.operations()?.is_empty());
        for result in [main.operation(id), main.cancel(id), main.send(&review)] {
            assert_eq!(result.err().unwrap().code(), Some("bitcoin/network"));
        }
    }
    let mut regtest = open(&mut f.storage, &mut f.chain)?;
    assert_eq!(regtest.operation(id)?.state, State::Prepared);
    assert_eq!(regtest.cancel(id)?.state, State::Cancelled);
    assert!(f.chain.attempts.is_empty());
    Ok(())
}

#[test]
fn stale_confirmations_hold_the_original_payment_pending_without_relay() -> Result<()> {
    let mut f = Fixture::funded()?;
    let review = f.prepare()?;
    let id = &review.terms().operation_id;
    let sent = open(&mut f.storage, &mut f.chain)?.send(&review)?;
    let original = sent.receipt.unwrap().txid;
    f.chain.confirmed = true;
    for previous in [State::Pending, State::Confirmed] {
        f.chain.stale_confirmation = true;
        {
            let mut wallet = open(&mut f.storage, &mut f.chain)?;
            assert_eq!(wallet.operation(id)?.state, previous);
            assert_eq!(
                wallet.resume(id).err().unwrap().code(),
                Some("bitcoin/changed")
            );
            let retained = wallet.operation(id)?;
            assert_eq!(retained.state, State::Pending);
            let receipt = retained.receipt.unwrap();
            assert_eq!(receipt.txid, original);
            assert!(!receipt.confirmed);
            assert!(wallet.cancel(id).is_err());
        }
        f.chain.stale_confirmation = false;
        let current = open(&mut f.storage, &mut f.chain)?.resume(id)?;
        assert_eq!(current.state, State::Confirmed);
        assert_eq!(current.receipt.unwrap().txid, original);
        assert_eq!(f.chain.attempts.len(), 1);
    }
    Ok(())
}

#[test]
fn signing_rejects_a_replaced_review_chain_or_index() -> Result<()> {
    let mut f = Fixture::funded()?;
    f.chain.unindexed = true;
    assert_eq!(
        f.prepare().err().unwrap().code(),
        Some("bitcoin/unknown-input")
    );
    f.chain.unindexed = false;
    let review = f.prepare()?;
    let mut changed = serde_json::to_value(&review).unwrap();
    changed["amountSats"] = 9_999.into();
    let tampered: Review = serde_json::from_value(changed).unwrap();
    {
        let mut wallet = open(&mut f.storage, &mut f.chain)?;
        assert_eq!(
            wallet.send(&tampered).err().unwrap().code(),
            Some("bitcoin/review")
        );
    }
    f.chain.alternate_anchor = true;
    assert_eq!(
        open(&mut f.storage, &mut f.chain)?
            .send(&review)
            .err()
            .unwrap()
            .code(),
        Some("bitcoin/chain")
    );
    f.chain.alternate_anchor = false;
    f.chain.unindexed = true;
    let mut wallet = open(&mut f.storage, &mut f.chain)?;
    assert_eq!(
        wallet.send(&review).err().unwrap().code(),
        Some("bitcoin/unknown-input")
    );
    let id = &review.terms().operation_id;
    assert_eq!(wallet.operation(id)?.state, State::Prepared);
    assert_eq!(wallet.cancel(id)?.state, State::Cancelled);
    assert!(wallet.send(&review).is_err());
    assert!(f.chain.attempts.is_empty());
    Ok(())
}

#[test]
fn a_reviewed_publication_roundtrips_through_the_independent_reader() -> Result<()> {
    let mut f = Fixture::funded()?;
    let mut wallet = open(&mut f.storage, &mut f.chain)?;
    let body = b"disconnected bitcoin";
    let review = wallet.prepare_publication(
        &f.id,
        funding(&f.point),
        &f.destination,
        body,
        "text/plain",
        330,
    )?;
    let submitted = wallet.send(&review)?;
    let receipt = submitted.receipt.unwrap();
    assert!(receipt.commit_txid.is_some());
    assert_eq!(f.chain.attempts.len(), 2);
    let mut read = Read::new(
        Selector::Inscription(receipt.txid, 0),
        "REGTEST".into(),
        Filters::ordinals(),
        true,
    )?;
    read.start();
    read.wire(&f.chain.attempts[1])?;
    assert_eq!(read.phase, Phase::Decode);
    let chunks = read.resolution().content().body.as_ref().unwrap();
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].as_slice(), body);
    read.decoded(true)?;
    read.confirm(true)?;
    assert_eq!(read.phase, Phase::Done);
    Ok(())
}

#[test]
fn the_native_inventory_keeps_unknown_outputs_separate_from_available_sats() -> Result<()> {
    let mut f = Fixture::funded()?;
    {
        let mut wallet = open(&mut f.storage, &mut f.chain)?;
        assert_eq!(wallet.rename(&f.id, "renamed")?.id, f.id);
        let balance = wallet.balance(&f.id)?;
        assert_eq!(balance.available_sats, 100_000);
        assert_eq!(balance.unknown_sats, 0);
        let indexed = wallet.inscriptions(&f.id)?;
        assert!(indexed.complete && indexed.items.is_empty());
    }
    f.chain.unindexed = true;
    let mut wallet = open(&mut f.storage, &mut f.chain)?;
    assert_eq!(wallet.wallets()?[0].name, "renamed");
    let balance = wallet.balance(&f.id)?;
    assert_eq!(balance.owned_sats, 100_000);
    assert_eq!(balance.available_sats, 0);
    assert_eq!(balance.unknown_sats, 100_000);
    let partial = wallet.inscriptions(&f.id)?;
    assert!(!partial.complete && partial.items.is_empty());
    assert_eq!(partial.unknown_outpoints, vec![f.point.to_string()]);
    Ok(())
}
