//! Data-only scripts. Neither a taproot key nor an unguarded data
//! branch ever holds the reserve. Rebuild the complete expected opening,
//! including the control block, from the ordered transaction and bytes.
use super::{COUNT, Carrier, DOMAIN, Layout};
use anyhow::{Context, Result, ensure};
use bitcoin::{
    Script, ScriptBuf, Witness,
    opcodes::all::{OP_ENDIF, OP_IF},
    script::{Builder, Instruction, PushBytesBuf},
    secp256k1::{Secp256k1, XOnlyPublicKey},
    taproot::{LeafVersion, TaprootBuilder},
};
use std::str::FromStr;

// BIP341's unspendable point H. The key path still exists. Its security
// assumption applies to publication availability, never to a money output.
const NUMS: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

pub(super) struct Opening {
    pub script_pubkey: ScriptBuf,
    pub witness: Witness,
}

impl Layout {
    pub(super) fn opening(self, digest: &[u8; 32], index: usize, bytes: &[u8]) -> Result<Opening> {
        ensure!(bytes.len() == self.width(), "incomplete piece");
        let position = [u8::try_from(index / COUNT)?, u8::try_from(index % COUNT)?];
        let header = [DOMAIN.as_slice(), &position, digest].concat();
        let mut builder = Builder::new()
            .push_int(0)
            .push_opcode(OP_IF)
            .push_slice(PushBytesBuf::try_from(header)?);
        for range in self.chunks() {
            builder = builder.push_slice(PushBytesBuf::try_from(bytes[range].to_vec())?);
        }
        let script = builder.push_opcode(OP_ENDIF).push_int(1).into_script();
        ensure!(
            script.len() == self.script_size(),
            "wrong publication width"
        );
        match self.carrier() {
            Carrier::P2wsh => {
                ensure!(script.len() <= 3600, "oversized P2WSH script");
                Ok(Opening {
                    script_pubkey: script.to_p2wsh(),
                    witness: Witness::from_slice(&[script.as_bytes()]),
                })
            }
            Carrier::Taproot => {
                let secp = Secp256k1::verification_only();
                let key = XOnlyPublicKey::from_str(NUMS)?;
                let tree = TaprootBuilder::new()
                    .add_leaf(0, script.clone())?
                    .finalize(&secp, key)
                    .map_err(|_| anyhow::anyhow!("invalid data leaf"))?;
                let control = tree
                    .control_block(&(script.clone(), LeafVersion::TapScript))
                    .context("missing data branch")?
                    .serialize();
                Ok(Opening {
                    script_pubkey: ScriptBuf::new_p2tr_tweaked(tree.output_key()),
                    witness: Witness::from_slice(&[script.as_bytes(), control.as_slice()]),
                })
            }
        }
    }

    pub(super) fn extract(
        self,
        digest: &[u8; 32],
        i: usize,
        entry: &bitcoin::TxIn,
        output: &bitcoin::TxOut,
        dest: &mut [u8],
    ) -> Result<()> {
        ensure!(
            entry.script_sig.is_empty() && (1..=2).contains(&entry.witness.len()),
            "wrong data witness"
        );
        let piece = Script::from_bytes(&entry.witness[0]);
        ensure!(
            dest.len() == self.width() && piece.len() == self.script_size(),
            "wrong data size"
        );
        let mut pushes = piece.instructions_minimal().skip(3);
        for range in self.chunks() {
            let chunk = &mut dest[range];
            let Some(Instruction::PushBytes(value)) = pushes.next().transpose()? else {
                anyhow::bail!("missing data push")
            };
            ensure!(value.len() == chunk.len(), "wrong data length");
            chunk.copy_from_slice(value.as_bytes());
        }
        let expected = self.opening(digest, i, dest)?;
        ensure!(
            expected.script_pubkey == output.script_pubkey && expected.witness == entry.witness,
            "uncommitted publication witness"
        );
        Ok(())
    }
}
