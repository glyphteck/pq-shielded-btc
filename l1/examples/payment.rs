//! Native BIP86 payment using ephemeral keys and a synthetic regtest chain.
//! No wallet files, RPCs or network broadcasts. Never fund these addresses.
mod offline;
use bitcoin::Network;
use glyphteck_bitcoin::wallet::{Failure, Funding, Result, State, Wallet};
use offline::{Memory, Offline};
use zeroize::Zeroizing;

fn main() -> Result<()> {
    let mut storage_key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(storage_key.as_mut())
        .map_err(|_| Failure::new("randomness unavailable"))?;
    let mut storage = Memory::default();
    let mut chain = Offline::default();

    let (account, receive, recipient) = {
        let mut wallet = Wallet::open(
            &storage_key,
            glyphteck_bitcoin::DEFAULT_APPLICATION,
            "example",
            Network::Regtest,
            &mut storage,
            &mut chain,
        )?;
        let account = wallet.create("example")?;
        let receive = wallet.address(&account.id)?;
        let recipient = wallet.address(&account.id)?;
        (account, receive, recipient)
    };
    chain.fund(&receive, 100_000);

    let id = {
        let mut wallet = Wallet::open(
            &storage_key,
            glyphteck_bitcoin::DEFAULT_APPLICATION,
            "example",
            Network::Regtest,
            &mut storage,
            &mut chain,
        )?;
        let coin = wallet
            .utxos(&account.id)?
            .into_iter()
            .find(|o| o.spendable_as_bitcoin)
            .ok_or_else(|| Failure::new("no spendable fixture output"))?;
        let funding = Funding {
            outpoints: &[coin.point],
            sats_per_vbyte: 2.0,
            max_fee_sats: 1_000,
        };
        let mut proposal = [0; 16];
        getrandom::getrandom(&mut proposal).map_err(|_| Failure::new("randomness unavailable"))?;
        let review =
            wallet.prepare_payment(&account.id, proposal, funding, &recipient.address, 10_000)?;
        let terms = review.terms();
        // This example authorizes only the specified synthetic self-payment.
        assert_eq!(terms.destination, recipient.address);
        assert_eq!(terms.amount_sats, 10_000);
        assert!(terms.fee_sats <= 1_000);
        let sent = wallet.send(&review)?;
        assert_eq!(sent.state, State::Pending);
        println!(
            "paid {} test sats, fee {} test sats",
            terms.amount_sats, terms.fee_sats
        );
        sent.operation_id
    };

    chain.confirmed = true;
    let mut reopened = Wallet::open(
        &storage_key,
        glyphteck_bitcoin::DEFAULT_APPLICATION,
        "example",
        Network::Regtest,
        &mut storage,
        &mut chain,
    )?;
    let result = reopened.resume(&id)?;
    assert_eq!(result.state, State::Confirmed);
    println!("simulated confirmation of {}", result.receipt.unwrap().txid);
    Ok(())
}
