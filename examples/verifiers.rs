//! Offline setup. Compile from the pinned AIRs, independently of any payment.
//! Writes public verifier material to stdout. This example generates proofs.
use anyhow::{Result, ensure};
use pq_shielded_btc::{
    agg::{LocalSpendProof, Root, Shape, compile_verifiers, prove_local_spend},
    sha256_hash::{ASSET, InputNote, NoteTree, OutputNote, commitment, nullifier, owner},
    spend_air::Sha256Spend,
};

// Only the public dimensions of this spend affect circuit compilation.
// No deterministic witness generator or random tape from here enters a wallet.
fn sample(shape: Shape) -> Result<LocalSpendProof> {
    let (m, n) = shape.dimensions();
    let mut tree = NoteTree::new();
    let mut inputs = Vec::new();
    let mut markers = Vec::new();
    for i in 0..m {
        let sk = [i as u8 + 1; 32];
        let blinding = [i as u8 + 3; 32];
        let cm = commitment(2, ASSET, &owner(&sk), &blinding)?;
        tree.append(cm)?;
        markers.push(nullifier(&cm, &sk));
        inputs.push(InputNote {
            value: 2,
            sk,
            blinding,
            path: Vec::new(),
        });
    }
    for (i, input) in inputs.iter_mut().enumerate() {
        input.path = tree.path(i)?;
    }
    let outputs = (0..n)
        .map(|i| OutputNote {
            value: m as u64,
            owner: owner(&[5; 32]),
            blinding: [6 + i as u8; 32],
        })
        .collect::<Vec<_>>();
    let commitments = outputs
        .iter()
        .map(|o| commitment(o.value, ASSET, &o.owner, &o.blinding))
        .collect::<Result<Vec<_>>>()?;
    let spend = Sha256Spend {
        anchor: tree.len(),
        nullifier: markers[0],
        second_nullifier: markers.get(1).copied(),
        fee: 0,
        payout_sats: if n == 0 { 2 * m as u64 } else { 0 },
        payout_recipient: if n == 0 { [9; 32] } else { [0; 32] },
        commitments,
    };
    prove_local_spend(
        &tree.root(),
        &spend,
        &[10; 32],
        &inputs,
        &outputs,
        rand::random(),
    )
}

fn main() -> Result<()> {
    let mut pins = Vec::new();
    let mut args = std::env::args().skip(1);
    let profile = match args.next().as_deref() {
        Some("balanced") => Root::Balanced,
        Some("compact") => Root::Compact,
        _ => anyhow::bail!("expected a proof profile: balanced or compact"),
    };
    ensure!(args.next().is_none(), "expected one profile");
    for shape in Shape::ALL {
        eprintln!("compiling {shape:?}");
        pins.extend(compile_verifiers(profile, &sample(shape)?)?);
    }
    println!("{}", serde_json::to_string_pretty(&pins)?);
    Ok(())
}
