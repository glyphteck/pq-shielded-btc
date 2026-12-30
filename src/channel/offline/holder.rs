//! Durable local invoice records shared by the isolated participant and
//! the public-block recorder. No transport or chain selection lives here.
use super::*;
use crate::{
    ledger::DepositKind,
    pqsb::{Key, Purpose},
};
use bitcoin::secp256k1::rand::thread_rng;
use glyphteck_delivery::recovery::Store;

pub(super) const POLICY: Policy = Policy {
    confirmations: 1,
    claim_blocks: 3,
};

pub(super) fn channel_key(store: &Store) -> Result<Backup> {
    store.record("channel", || {
        Ok(Zeroizing::new(
            SecretKey::new(&mut thread_rng()).secret_bytes().to_vec(),
        ))
    })
}

pub(super) fn key(store: &Store, label: &str) -> Result<Key> {
    Key::issue(store, label, Purpose::Individual)
}

pub(super) fn issue(store: &Store, seed: &Backup, payments: &[u64]) -> Result<OfflineInvoice> {
    total(payments)?;
    let invoice = OfflineInvoice::new(
        &Wallet::from_backup(seed)?,
        &channel_key(store)?,
        key(store, "payout")?.address(),
        payments,
    )?;
    let saved = seed
        .reopen()?
        .remember("invoice", b"offline/v1", || Ok(invoice.clone()))?;
    ensure!(saved == invoice, "invoice changed");
    Ok(saved)
}

pub(super) fn issued(seed: &Backup) -> Result<OfflineInvoice> {
    seed.reopen()?
        .recall("invoice", b"offline/v1")?
        .context("missing invoice")
}

pub(super) fn receiver(
    store: &Store,
    seed: &Backup,
    invoice: &OfflineInvoice,
) -> Result<(Wallet, Backup)> {
    let signer = store.existing("channel")?;
    let payout = Key::restore(store.existing("payout")?)?;
    ensure!(
        payout.address() == invoice.envelope.payout,
        "unrecoverable payout"
    );
    Ok((Wallet::from_backup(seed)?, signer))
}

pub(super) fn payer(
    signer: &Backup,
    returned: [u8; 32],
    invoice: &OfflineInvoice,
    delay: u16,
) -> Result<Contract> {
    let buyer = receipt::signer(signer)?;
    Ok(invoice.terms(
        PublicKey::from_secret_key(&Secp256k1::new(), &buyer),
        returned,
        delay,
    ))
}

impl InvoiceOrder<'_> {
    pub(super) fn opening(&self, wallet: &Wallet) -> Result<Vec<u8>> {
        wallet.issue(self.capacity_sats, DepositKind::Derived)?.encode()
    }

    pub(super) fn open(
        &self,
        opening: &[u8],
        node: &RegtestNode,
        at: u32,
        source: Coin,
    ) -> Result<Channel> {
        let Envelope::Deposit(credit) = Envelope::decode(opening)? else {
            anyhow::bail!("missing payment credit")
        };
        ensure!(credit.sats == self.capacity_sats, "wrong opening amount");
        self.terms.open(node, POLICY, at, source, credit)
    }
}
