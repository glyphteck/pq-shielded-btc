//! An authenticated dictionary of public commitments and spent markers.
//! Route by the first 16 bits. Sorted collision buckets retain all 256 bits.
//! A wallet opens only the buckets touched by a transition. Other subtrees
//! remain hashes, including when the selected input is an old note.
use super::*;
use alloc::boxed::Box;

const LEVELS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub(crate) enum Entry {
    Note(u64),
    Spent,
}

#[derive(Clone, Default, BorshSerialize, BorshDeserialize)]
pub(crate) enum Index {
    #[default]
    Empty,
    Branch(Box<Index>, Box<Index>),
    Page(Vec<(Hash, Entry)>),
    Closed(Hash),
}

fn right(key: &Hash, depth: usize) -> bool {
    (key[depth / 8] & (0x80 >> (depth % 8))) != 0
}

impl Index {
    pub fn root(&self) -> Hash {
        match self {
            Self::Empty => [0; 32],
            Self::Closed(root) => *root,
            Self::Page(items) => hash(b"shielded/index/page/v1\0", items),
            Self::Branch(left, right) => {
                hash(b"shielded/index/node/v1\0", &(left.root(), right.root()))
            }
        }
    }

    pub fn insert(&mut self, key: Hash, value: Entry) -> Option<()> {
        let mut node = self;
        for depth in 0..LEVELS {
            if matches!(node, Self::Empty) {
                *node = Self::Branch(Box::default(), Box::default());
            }
            let Self::Branch(l, r) = node else {
                return None;
            };
            node = if right(&key, depth) { r } else { l };
        }
        if matches!(node, Self::Empty) {
            *node = Self::Page(Vec::new())
        }
        let Self::Page(items) = node else { return None };
        let index = items.binary_search_by_key(&key, |entry| entry.0).err()?;
        items.insert(index, (key, value));
        Some(())
    }

    pub fn get(&self, key: &Hash) -> Option<Entry> {
        let mut node = self;
        for depth in 0..LEVELS {
            let Self::Branch(l, r) = node else {
                return None;
            };
            node = if right(key, depth) { r } else { l };
        }
        let Self::Page(items) = node else { return None };
        let index = items.binary_search_by_key(key, |entry| entry.0).ok()?;
        Some(items[index].1)
    }

    pub fn witness(&self, mut keys: Vec<Hash>) -> Self {
        keys.sort_unstable();
        self.paths(&keys, 0)
    }
    fn paths(&self, keys: &[Hash], depth: usize) -> Self {
        if keys.is_empty() {
            return Self::Closed(self.root());
        }
        let Self::Branch(l, r) = self else {
            return self.clone();
        };
        let split = keys.partition_point(|key| !right(key, depth));
        Self::Branch(
            Box::new(l.paths(&keys[..split], depth + 1)),
            Box::new(r.paths(&keys[split..], depth + 1)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn two_full_keys_in_one_bucket_and_a_separate_update() {
        let first = [0; 32];
        let mut second = first;
        second[31] = 1;
        let third = [0x88; 32];
        let mut full = Index::default();
        full.insert(first, Entry::Note(0)).unwrap();
        full.insert(second, Entry::Note(1)).unwrap();
        full.insert([0x55; 32], Entry::Note(2)).unwrap();
        let mut proof = full.witness(vec![second, third]);
        assert_eq!(full.root(), proof.root());
        assert!(proof.get(&first) == Some(Entry::Note(0)));
        assert!(proof.get(&second) == Some(Entry::Note(1)));
        full.insert(third, Entry::Spent).unwrap();
        proof.insert(third, Entry::Spent).unwrap();
        assert_eq!(full.root(), proof.root());
    }
}
