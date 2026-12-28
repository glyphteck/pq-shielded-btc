//! Both wallets have exactly two private output slots in a payment.
use anyhow::{Context, Result, ensure};

#[derive(Clone, Copy)]
pub enum NoteBudget {
    WithChange(u64),
    Exact(u64),
}

impl NoteBudget {
    /// One recipient reserves a slot for positive change. Two recipients must
    /// be explicitly priced and use all available value after external costs.
    pub fn for_payments<T>(orders: &[(T, u64)], costs: u64) -> Result<Self> {
        ensure!(
            (1..=2).contains(&orders.len()),
            "expected one or two recipients"
        );
        let total = orders.iter().try_fold(costs, |sum, (_, sats)| {
            ensure!(*sats > 0, "empty payment");
            sum.checked_add(*sats).context("payment overflow")
        })?;
        Ok(if orders.len() == 1 {
            Self::WithChange(total)
        } else {
            Self::Exact(total)
        })
    }

    pub fn change(self, available: u64) -> Result<u64> {
        match self {
            Self::WithChange(cost) => {
                ensure!(available > cost, "payment must leave positive change");
                Ok(available - cost)
            }
            Self::Exact(cost) => {
                ensure!(available == cost, "two recipients require exact funding");
                Ok(0)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_route_an_implicit_remainder_to_a_recipient() -> Result<()> {
        let pair = NoteBudget::for_payments(&[((), 10), ((), 20)], 3)?;
        assert_eq!(pair.change(33)?, 0);
        assert!(pair.change(32).is_err());
        assert!(pair.change(34).is_err());
        let one = NoteBudget::for_payments(&[((), 10)], 3)?;
        assert_eq!(one.change(33)?, 20);
        assert!(one.change(13).is_err());
        assert!(NoteBudget::for_payments(&[((), u64::MAX)], 1).is_err());
        assert!(NoteBudget::for_payments(&[((), 1), ((), 0)], 0).is_err());
        assert!(NoteBudget::for_payments(&[((), 1); 3], 0).is_err());
        Ok(())
    }
}
