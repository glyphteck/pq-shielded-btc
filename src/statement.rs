//! Fixed-width ordered aggregation. Adapted from PostCryptum Research's
//! sb_batch.rs (77ph/shielded-bitcoin, Apache-2.0). See vendor/README.md.
//! The verifier derives this digest from authenticated public spend bodies.
//! No part of the statement comes from a prover-supplied list of digests.
use crate::spend_air::F;
use anyhow::{Result, ensure};
use p3_field::{PrimeCharacteristicRing, extension::BinomialExtensionField};
use p3_koala_bear::default_koalabear_poseidon2_16;
use p3_symmetric::Permutation;

pub(crate) const MAX_LEAVES: usize = 32;
pub(crate) type Challenge = BinomialExtensionField<F, 4>;

pub(crate) fn width(n: usize) -> Result<usize> {
    ensure!(
        (1..=MAX_LEAVES).contains(&n),
        "unsupported proof group size"
    );
    Ok(n.next_power_of_two().max(2))
}

fn tag(level: usize) -> F {
    F::from_usize(0x4753_0000 + level)
}

pub(crate) fn node_tag(level: usize) -> Challenge {
    Challenge::from(tag(level))
}

// One extension-field limb is four base elements. Match the circuit's
// overwrite sponge exactly, including the last half-rate absorption.
pub(crate) fn merge(level: usize, left: &[F], right: &[F]) -> Vec<F> {
    let mut input = vec![tag(level), F::ZERO, F::ZERO, F::ZERO];
    for values in [left, right] {
        input.extend([F::from_usize(values.len()), F::ZERO, F::ZERO, F::ZERO]);
        input.extend_from_slice(values);
        input.resize(input.len().next_multiple_of(4), F::ZERO);
    }
    let perm = default_koalabear_poseidon2_16();
    let mut state = [F::ZERO; 16];
    for chunk in input.chunks(8) {
        state[..chunk.len()].copy_from_slice(chunk);
        perm.permute_mut(&mut state);
    }
    state[..8].to_vec()
}

/// Duplicate only the last proof for an incomplete layer, as in a bitcoin
/// merkle tree. The ledger rejects repeated spend markers before folding, so
/// a repeated proof never represents an additional debit or credit.
pub(crate) fn root(mut layer: Vec<Vec<F>>) -> Result<Vec<F>> {
    width(layer.len())?;
    let mut level = 1;
    loop {
        layer = layer
            .chunks(2)
            .map(|pair| merge(level, &pair[0], pair.last().unwrap()))
            .collect();
        if layer.len() == 1 {
            return Ok(layer.pop().unwrap());
        }
        level += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_and_length_bound() -> Result<()> {
        let a = vec![F::ONE; 109];
        let mut b = a.clone();
        b[108] = F::TWO;
        assert_ne!(merge(1, &a, &b), merge(1, &b, &a));
        assert_ne!(merge(1, &a, &b), merge(2, &a, &b));
        let mut padded = a.clone();
        padded.push(F::ZERO);
        assert_ne!(merge(1, &a, &b), merge(1, &padded, &b));
        for n in 1..=MAX_LEAVES {
            let mut values = vec![a.clone(); n];
            let original = root(values.clone())?;
            assert_eq!(original.len(), 8);
            *values.last_mut().unwrap() = b.clone();
            assert_ne!(original, root(values)?);
        }
        assert!(root(vec![]).is_err());
        assert!(root(vec![a; MAX_LEAVES + 1]).is_err());
        Ok(())
    }
}
