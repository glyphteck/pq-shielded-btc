//! Deliver a private authorization to the receiving wallet. A carrier
//! sees a fixed-size ciphertext. The recipient checks the offered credit
//! and constructs the public transaction without any other wallet online.
use super::*;
use crate::{participant::Invoice, program::Programs};
use glyphteck_binding::{MAX_DATA_BYTES, MAX_SEAL_BYTES};
use glyphteck_delivery::{
    local::{packet, unpack},
    open_parcel, parse_public_key, public_key, seal_parcel,
};
use zeroize::Zeroizing;

// A single virtual input and the pool output. Leave room for the proof,
// event, witness overhead and bitcoin transaction fields independently.
const WIDTH: usize = MAX_DATA_BYTES + MAX_SEAL_BYTES + 1024;
const SEALED: usize = WIDTH
    + glyphteck_delivery::MLKEM768_CT_LEN
    + glyphteck_delivery::NONCE
    + glyphteck_delivery::MAC;

fn context(pool: Hash, owner: Hash) -> Hash {
    hash(b"independent-notes/delivery/v1\0", &(pool, owner))
}

/// Give the payer a separate key for pending authorizations. A viewing
/// key can open confirmed notes but never this private handoff.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    pool: Hash,
    pub(super) note: Invoice,
    delivery: Vec<u8>,
}

impl Request {
    pub(super) fn new(wallet: &Wallet, pool: Hash) -> Self {
        Self {
            pool,
            note: Invoice::new(wallet),
            delivery: public_key(wallet.authorization_key(pool).encapsulation_key()),
        }
    }
}

pub(super) fn send(
    book: &Book,
    wallet: &Wallet,
    view: &WalletWitness,
    request: Request,
    amount: u64,
) -> Result<Vec<u8>> {
    ensure!(
        request.pool == book.tip().pool()?.id,
        "different invoice pool"
    );
    let address = request.note.address()?;
    let owner = address.owner;
    ensure!(
        request.delivery != public_key(&address.kem),
        "reused viewing key"
    );
    let key = parse_public_key(&request.delivery)?;
    let action = view.spend(wallet, vec![(address, amount)], None, PROOF_FEE)?;
    let certificate = book.draft(view, action)?.prove(&Programs::pinned()?.pool)?;
    book.verify(&certificate)?;
    let binding = context(book.tip().pool()?.id, owner);
    let sealed = seal_parcel(&key, &binding, Zeroizing::new(packet(&certificate, WIDTH)?))?;
    ensure!(sealed.len() == SEALED);
    Ok(sealed)
}

fn open(pool: Hash, owner: &Wallet, sealed: &[u8]) -> Result<Certificate> {
    ensure!(sealed.len() == SEALED, "wrong authorization width");
    let bytes = open_parcel(
        &owner.authorization_key(pool),
        &context(pool, owner.owner()),
        sealed,
    )
    .context("unreadable authorization")?;
    unpack(&*bytes)
}

pub(super) struct Checked {
    pub certificate: Certificate,
    pub after: Hash,
}

/// Authenticate the old receipt and preview the actual live successor.
/// A valid authorization for somebody else must not trigger proving. The
/// returned root is an expectation only. No balance is credited here.
pub(super) fn receive(
    book: &Book,
    wallet: &Wallet,
    view: &WalletWitness,
    sealed: &[u8],
    expected_sats: u64,
) -> Result<Checked> {
    let certificate = open(book.tip().pool()?.id, wallet, sealed)?;
    let before = book.tip().id;
    let (predicted, proposed) = book.preview(&certificate)?;
    check_credit(before, &predicted, &proposed, wallet, view, expected_sats)?;
    Ok(Checked {
        certificate,
        after: proposed.after,
    })
}

pub(super) fn check_credit(
    before: Hash,
    predicted: &Checkpoint,
    proposed: &Applied,
    wallet: &Wallet,
    view: &WalletWitness,
    expected_sats: u64,
) -> Result<()> {
    ensure!(predicted.payouts.is_empty(), "expected an internal payment");
    let next = proposed
        .follow(before, wallet, view)?
        .context("pool closed")?;
    ensure!(
        expected_sats > 0
            && next.notes() == view.notes() + 1
            && next.sats()?.checked_sub(view.sats()?) == Some(expected_sats),
        "wrong credit for this recipient"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use glyphteck_delivery::recovery::Backup;
    use glyphteck_regtest::spending;

    #[test]
    fn sealed_authorizations_require_the_pool_recipient_and_verified_spend() -> Result<()> {
        let seed = Backup::new(&[41; 32])?;
        let owner = Wallet::recover(&seed)?;
        let other = Wallet::recover(&Backup::new(&[42; 32])?)?;
        let deposit = owner.deposit(1_000_000)?;
        let (pool, _) = Pool::open([1; 32], 0, deposit.value, &deposit).context("opening")?;
        let view = WalletWitness::restore(&owner, &pool, &[deposit.delivery()])?;
        let id = pool.id;
        let book = Book::new(pool, deposit.value)?;
        let prior = book.tip().id;
        let request = Request::new(&owner, id);
        assert_ne!(request.delivery, public_key(&owner.address().kem));
        assert_ne!(request.delivery, Request::new(&owner, [0; 32]).delivery);
        let unsigned = Certificate {
            position: 0,
            tx: spending(OutPoint::null(), Vec::new()),
        };
        let mut bytes = seal_parcel(
            &parse_public_key(&request.delivery)?,
            &context(id, owner.owner()),
            Zeroizing::new(packet(&unsigned, WIDTH)?),
        )?;
        assert_eq!(bytes.len(), SEALED);
        drop(owner);
        let recovered = Wallet::recover(&seed)?;
        let opened = open(id, &recovered, &bytes)?;
        assert_eq!(opened.position, 0);
        assert_eq!(opened.tx, unsigned.tx);
        assert!(open(id, &other, &bytes).is_err());
        assert!(open([0; 32], &recovered, &bytes).is_err());
        assert!(receive(&book, &recovered, &view, &bytes, 1).is_err());
        assert_eq!(book.tip().id, prior);
        bytes[SEALED - 1] ^= 1;
        assert!(open(id, &recovered, &bytes).is_err());
        assert!(open(id, &recovered, &bytes[..SEALED - 1]).is_err());
        Ok(())
    }
}
