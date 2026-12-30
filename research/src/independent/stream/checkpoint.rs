//! An optional, encrypted restart point for the receiving device. An
//! independently chosen Bitcoin output authenticates the starting state.
//! Only the owner can vouch for which unspent openings belong in the cache.
use super::*;
use borsh::BorshDeserialize;
use glyphteck_delivery::local::{decode, encode};
use zeroize::Zeroizing;

fn context(coin: &Coin) -> Result<Vec<u8>> {
    encode(&(b"independent-notes/wallet-cache/v1".as_slice(), coin))
}

impl WalletScan {
    /// Save only a checked live prefix. The opaque bytes belong to this
    /// device's encrypted backup. Keep them private. They reveal size.
    /// After closure there is no live witness to advance.
    pub fn checkpoint(&self, saved: &Backup, expected: &Coin) -> Result<Vec<u8>> {
        let (live, recovered) = self.current.as_ref().context("no verified history")?;
        ensure!(live.backing()? == expected, "unverified checkpoint");
        let view = recovered.witness.as_ref().context("closed pool")?;
        view.check_owner(&Wallet::recover(saved)?)?;
        let history: Vec<_> = recovered
            .withdrawals
            .iter()
            .map(|w| (&w.coin, w.label))
            .collect();
        let mut plain = Zeroizing::new(borsh::to_vec(&(live.book.state()?, encode(&history)?))?);
        view.save(&mut plain)?;
        saved.reopen()?.seal_cache(&context(expected)?, plain)
    }

    /// Resume with an independently validated earlier coin. Apply only its
    /// successors and still call finish with the independently selected tip.
    /// A reorganization before this coin requires an earlier checkpoint or
    /// a fresh scan. This cache conveys no signing authority.
    pub fn resume(saved: &Backup, expected: &Coin, cache: &[u8]) -> Result<Self> {
        let record = saved.reopen()?;
        let bytes = record.open_cache(&context(expected)?, cache)?;
        let mut input = bytes.as_slice();
        let (state, history): (rolling::State, Vec<u8>) =
            BorshDeserialize::deserialize(&mut input)?;
        let images = Images::pinned()?;
        ensure!(
            state.image == images.pool
                && state.fee == PROOF_FEE
                && state.deposit_fee == state_fee(true)
                && state.history.valid(),
            "different payment rules"
        );
        let wallet = Wallet::recover(saved)?;
        let (witness, pool) = WalletWitness::resume(&wallet, input)?;
        ensure!(
            pool.root() == state.tip.root && witness.sats()? <= state.tip.balance,
            "wrong saved note state"
        );
        let book = Book {
            image: images.pool,
            head: Checkpoint {
                id: state.tip.id(images.pool),
                balance: state.tip.balance,
                pool: Some(pool),
                payouts: vec![],
                state: Some(state),
            },
            undo: None,
        };
        let live = Live::resume(book, expected.clone(), images.rolling)?;
        let withdrawals = decode::<Vec<(Coin, Hash)>>(&history)?
            .into_iter()
            .map(|(coin, label)| Withdrawal { coin, label })
            .collect();
        Ok(Self {
            wallet,
            current: Some((
                live,
                Recovered {
                    witness: Some(witness),
                    withdrawals,
                },
            )),
        })
    }
}
