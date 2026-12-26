//! Profile-parametric append-only Merkle note tree and sparse-Merkle nullifier set.
//! A payment can name any prefix of the note tree and refresh its public witness without keys.
use crate::{
    Hash, hash_bytes,
    profile::{Digest32, PathStep, Profile},
    wire::digest,
};
use anyhow::{Context, Result, ensure};
use sparse_merkle_tree::{
    CompiledMerkleProof, H256, SparseMerkleTree, blake2b::Blake2bHasher,
    default_store::DefaultStore,
};
use std::sync::LazyLock;

pub const TREE_DEPTH: usize = 20;
const LIMIT: u32 = 1 << TREE_DEPTH;

fn build_empty(profile: Profile) -> [Digest32; TREE_DEPTH + 1] {
    let mut roots = [[0u8; 32]; TREE_DEPTH + 1];
    for i in 0..TREE_DEPTH {
        roots[i + 1] = profile.compress(&roots[i], &roots[i]).expect("empty tree");
    }
    roots
}

static EMPTY_POSEIDON2: LazyLock<[Digest32; TREE_DEPTH + 1]> =
    LazyLock::new(|| build_empty(Profile::Poseidon2));
static EMPTY_SHA256: LazyLock<[Digest32; TREE_DEPTH + 1]> =
    LazyLock::new(|| build_empty(Profile::Sha256));

fn empty_roots(profile: Profile) -> &'static [Digest32; TREE_DEPTH + 1] {
    match profile {
        Profile::Poseidon2 => &EMPTY_POSEIDON2,
        Profile::Sha256 => &EMPTY_SHA256,
    }
}

fn cover(mut start: u32, end: u32) -> impl Iterator<Item = (usize, usize)> {
    std::iter::from_fn(move || {
        if start >= end {
            return None;
        }
        let level = start.trailing_zeros().min((end - start).ilog2());
        let index = start >> level;
        start += 1 << level;
        Some((level as usize, index as usize))
    })
}

#[derive(Clone)]
pub(crate) struct Frontier {
    profile: Profile,
    pub count: u32,
    roots: Vec<(usize, Digest32)>,
}

impl Frontier {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            count: 0,
            roots: Vec::new(),
        }
    }

    fn push(&mut self, mut depth: usize, mut right: Digest32) -> Result<()> {
        let size = 1 << depth;
        ensure!(
            self.count % size == 0 && self.count + size <= LIMIT,
            "note tree capacity"
        );
        self.count += size;
        while self.roots.last().is_some_and(|(d, _)| *d == depth) {
            let (_, left) = self.roots.pop().context("missing subtree")?;
            right = self.profile.compress(&left, &right)?;
            depth += 1;
        }
        self.roots.push((depth, right));
        Ok(())
    }

    pub fn append(&mut self, note: Digest32) -> Result<()> {
        self.push(0, note)
    }

    pub fn extend_to(&mut self, end: u32, bytes: &mut &[u8]) -> Result<()> {
        ensure!((self.count..=LIMIT).contains(&end), "invalid checkpoint");
        for (level, _) in cover(self.count, end) {
            self.push(level, digest(self.profile, bytes)?)?;
        }
        Ok(())
    }

    pub fn root(&self) -> Result<Digest32> {
        let empty = empty_roots(self.profile);
        let mut full = self.clone();
        for (level, _) in cover(self.count, LIMIT) {
            full.push(level, empty[level])?;
        }
        let [(TREE_DEPTH, root)] = full.roots.as_slice() else {
            anyhow::bail!("incomplete frontier")
        };
        Ok(*root)
    }
}

pub(crate) struct Notes {
    profile: Profile,
    layers: [Vec<Digest32>; TREE_DEPTH + 1],
}

impl Notes {
    pub fn new(profile: Profile) -> Self {
        Self {
            profile,
            layers: core::array::from_fn(|_| Vec::new()),
        }
    }

    pub fn len(&self) -> u32 {
        self.layers[0].len() as u32
    }

    pub fn append(&mut self, leaf: Digest32) -> Result<()> {
        ensure!(self.len() < LIMIT, "note tree full");
        let empty = empty_roots(self.profile);
        let mut index = self.len() as usize;
        let mut node = leaf;
        for (depth, layer) in self.layers.iter_mut().enumerate() {
            if index == layer.len() {
                layer.push(node);
            } else {
                layer[index] = node;
            }
            if depth < TREE_DEPTH {
                let sibling = layer.get(index ^ 1).unwrap_or(&empty[depth]);
                node = if index & 1 == 1 {
                    self.profile.compress(sibling, &node)?
                } else {
                    self.profile.compress(&node, sibling)?
                };
                index >>= 1;
            }
        }
        Ok(())
    }

    pub fn root(&self) -> Digest32 {
        let empty = empty_roots(self.profile);
        self.layers[TREE_DEPTH]
            .first()
            .copied()
            .unwrap_or(empty[TREE_DEPTH])
    }

    pub fn root_at(&self, anchor: u32) -> Result<Digest32> {
        ensure!(anchor <= self.len(), "anchor past tip");
        let mut frontier = Frontier::new(self.profile);
        for (level, i) in cover(0, anchor) {
            frontier.push(level, self.layers[level][i])?;
        }
        frontier.root()
    }

    pub fn path(&self, index: usize) -> Result<Vec<PathStep>> {
        ensure!(index < self.len() as usize, "unknown note");
        let empty = empty_roots(self.profile);
        Ok((0..TREE_DEPTH)
            .map(|d| {
                let i = index >> d;
                PathStep {
                    sibling: self.layers[d].get(i ^ 1).copied().unwrap_or(empty[d]),
                    right: i & 1 == 1,
                }
            })
            .collect())
    }

    pub fn checkpoint(&self, anchor: u32, bytes: &mut Vec<u8>) -> Result<()> {
        ensure!(anchor <= self.len());
        for (level, i) in cover(0, anchor).chain(cover(anchor, self.len())) {
            bytes.extend(self.layers[level][i]);
        }
        Ok(())
    }
}

pub(crate) type Spent = SparseMerkleTree<Blake2bHasher, H256, DefaultStore<H256>>;

pub(crate) fn key(nf: &Digest32) -> H256 {
    hash_bytes(b"nullifier", &[nf]).into()
}

pub(crate) fn marked() -> H256 {
    [1; 32].into()
}

pub(crate) fn insert(root: Hash, nf: &Digest32, bytes: &[u8]) -> Result<Hash> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= 1 + 256 * 66,
        "bad nullifier path"
    );
    let proof = CompiledMerkleProof(bytes.to_vec());
    let k = key(nf);
    let old = proof.compute_root::<Blake2bHasher>(vec![(k, H256::zero())])?;
    ensure!(old == H256::from(root), "spent note or invalid path");
    Ok(proof
        .compute_root::<Blake2bHasher>(vec![(k, marked())])?
        .into())
}
