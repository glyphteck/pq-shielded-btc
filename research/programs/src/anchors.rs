//! Append accepted anchor IDs to a binary Merkle forest. The frontier
//! holds the roots of the complete subtrees covering [0, count), largest
//! first. Its encoding is identical for the guest and a pruned wallet.
//! Only the local index needs the descendants to produce inclusion paths.
use super::{BorshDeserialize, BorshSerialize, Hash, Vec, hash};
#[cfg(not(target_os = "zkvm"))]
use std::sync::Arc;

#[derive(Clone, BorshSerialize, BorshDeserialize)]
struct Tree {
    root: Hash,
    #[cfg(not(target_os = "zkvm"))]
    #[borsh(skip)]
    children: Option<Arc<[Tree; 2]>>,
}

fn parent(left: Hash, right: Hash) -> Hash {
    hash(b"independent-notes/branch/v1\0", &(left, right))
}

impl Tree {
    fn leaf(root: Hash) -> Self {
        Self {
            root,
            #[cfg(not(target_os = "zkvm"))]
            children: None,
        }
    }

    fn join(left: Self, right: Self) -> Self {
        Self {
            root: parent(left.root, right.root),
            #[cfg(not(target_os = "zkvm"))]
            children: Some(Arc::new([left, right])),
        }
    }
}

#[derive(Clone, BorshSerialize, BorshDeserialize)]
pub struct Frontier {
    count: u64,
    peaks: Vec<Tree>,
}

#[derive(BorshSerialize, BorshDeserialize)]
pub struct Path {
    pub position: u64,
    pub siblings: Vec<Hash>,
}

impl Frontier {
    #[cfg(not(target_os = "zkvm"))]
    pub fn first(id: Hash) -> Self {
        Self {
            count: 1,
            peaks: Vec::from([Tree::leaf(id)]),
        }
    }

    pub fn valid(&self) -> bool {
        self.count > 0 && self.peaks.len() == self.count.count_ones() as usize
    }

    /// Appending merges exactly the trailing occupied levels. None of
    /// the old leaves or new sibling hashes come from the sender.
    pub fn append(&mut self, id: Hash) -> Option<()> {
        if !self.valid() {
            return None;
        }
        let next = self.count.checked_add(1)?;
        let mut subtree = Tree::leaf(id);
        for _ in 0..self.count.trailing_ones() {
            subtree = Tree::join(self.peaks.pop()?, subtree);
        }
        self.peaks.push(subtree);
        self.count = next;
        Some(())
    }

    fn containing(&self, position: u64) -> Option<(&Tree, u32)> {
        if position >= self.count || !self.valid() {
            return None;
        }
        // The first bit where the position falls below the exclusive
        // end identifies the height of its complete subtree.
        let level = (position ^ self.count).ilog2();
        let index = (self.count >> level).count_ones() - 1;
        Some((self.peaks.get(index as usize)?, level))
    }

    pub fn contains(&self, mut id: Hash, path: &Path) -> bool {
        let Some((peak, level)) = self.containing(path.position) else {
            return false;
        };
        if path.siblings.len() != level as usize {
            return false;
        }
        for (height, &sibling) in path.siblings.iter().enumerate() {
            id = if (path.position >> height) & 1 == 0 {
                parent(id, sibling)
            } else {
                parent(sibling, id)
            }
        }
        peak.root == id
    }
}

#[cfg(not(target_os = "zkvm"))]
impl Frontier {
    pub fn latest(&self) -> Option<u64> {
        self.count.checked_sub(1)
    }

    pub fn path(&self, position: u64) -> Option<Path> {
        let (mut tree, height) = self.containing(position)?;
        let mut siblings = Vec::with_capacity(height as usize);
        for bit in (0..height).rev() {
            let children = tree.children.as_ref()?;
            let side = ((position >> bit) & 1) as usize;
            siblings.push(children[1 - side].root);
            tree = &children[side];
        }
        siblings.reverse();
        Some(Path { position, siblings })
    }

    pub fn prune(&mut self) {
        for peak in &mut self.peaks {
            peak.children = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_prefix_uses_the_same_frontier_after_pruning() {
        let id = |n: u64| hash(b"test/leaf", &n);
        let mut full = Frontier::first(id(0));
        let mut pruned = full.clone();
        for n in 1..=130 {
            if n > 1 {
                full.append(id(n - 1)).unwrap();
                pruned.append(id(n - 1)).unwrap();
            }
            pruned.prune();
            let bytes = borsh::to_vec(&full).unwrap();
            assert_eq!(bytes.len(), 12 + 32 * n.count_ones() as usize);
            assert_eq!(borsh::to_vec(&pruned).unwrap(), bytes);
            let verifier: Frontier = borsh::from_slice(&bytes).unwrap();
            assert_eq!(verifier.latest(), Some(n - 1));
            for position in 0..n {
                let mut path = full.path(position).unwrap();
                assert!(verifier.contains(id(position), &path));
                assert!(!verifier.contains(id(n), &path));
                if let Some(sibling) = path.siblings.first_mut() {
                    sibling[0] ^= 1;
                    assert!(!verifier.contains(id(position), &path));
                    path.siblings.remove(0);
                    assert!(!verifier.contains(id(position), &path));
                }
                path = full.path(position).unwrap();
                path.position = n;
                assert!(!verifier.contains(id(position), &path));
                path.position = position;
                path.siblings.push([0; 32]);
                assert!(!verifier.contains(id(position), &path));
            }
            assert!(full.path(n).is_none());
        }
    }
}
