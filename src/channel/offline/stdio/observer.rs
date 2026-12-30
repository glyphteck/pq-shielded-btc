//! One disconnected observer per open role and session. Only public blocks
//! are reused. Each request still opens the wallet and its live journal.
use super::*;
use glyphteck_regtest::Engine;

#[derive(Default)]
pub(super) struct Observer {
    selected: Option<Selected>,
}

struct Selected {
    node: RegtestNode,
    tip: (u32, bitcoin::BlockHash),
    blocks: Vec<String>,
}

impl Observer {
    pub(super) fn stop(&mut self) -> Result<()> {
        if let Some(previous) = self.selected.take() {
            previous.node.stop()?;
        }
        Ok(())
    }

    pub(super) fn observe<T>(
        &mut self,
        branch: &Branch,
        operation: impl FnOnce(&RegtestNode) -> Result<T>,
    ) -> Result<T> {
        branch.validate()?;
        // A shorter or competing history needs a new datadir. Invalidating
        // blocks in place could put a disconnected claim into the mempool.
        if let Some(old) = &self.selected
            && !branch.blocks.starts_with(&old.blocks)
        {
            self.stop()?;
        }
        let live = match &mut self.selected {
            Some(live) => {
                ensure!(live.node.tip()? == live.tip, "observer tip changed");
                live
            }
            empty => {
                let node = RegtestNode::start(Engine::Stock)?;
                empty.insert(Selected {
                    tip: node.tip()?,
                    node,
                    blocks: Vec::new(),
                })
            }
        };
        let suffix = &branch.blocks[live.blocks.len()..];
        if !suffix.is_empty() {
            for raw in suffix {
                live.node.submit_block(raw)?;
            }
            // Retain the node's exact serialization, including witnesses.
            // A matching height and header alone cannot justify reuse.
            let tip = live.node.tip()?;
            let blocks = live.node.blocks_after(live.tip, tip)?;
            ensure!(blocks.as_slice() == suffix, "different block bytes");
            live.blocks.extend(blocks);
            live.tip = tip;
        }
        ensure!(
            live.tip.0 == branch.height && live.tip.1.to_string() == branch.tip,
            "wrong tip"
        );
        let result = operation(&live.node)?;
        ensure!(live.node.tip()? == live.tip, "branch changed");
        Ok(result)
    }
}
