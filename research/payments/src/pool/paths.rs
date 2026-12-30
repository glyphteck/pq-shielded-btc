//! Keep a proof of owned notes across public updates. The publisher needs
//! only the changed keys. It never needs a list of wallet commitments.
use super::{Event, Hash, Index, Payment, Pool};
use alloc::vec::Vec;

impl Pool {
    /// Retain complete collision pages for the requested keys and close
    /// unrelated branches. Missing paths cannot be reopened from a hash.
    pub fn paths(&self, keys: Vec<Hash>) -> Self {
        let mut index = self.index.witness(keys);
        index.compact_empty();
        Self {
            id: self.id,
            positions: self.positions,
            index,
        }
    }

    /// Same public pre-state paths for every observer of this event.
    pub fn update_paths(&self, event: &Event) -> Self {
        let mut keys = Vec::new();
        match event {
            Event::Deposit(d) => keys.push(d.delivery().commitment),
            Event::Spend {
                nullifiers, notes, ..
            } => {
                keys.extend(nullifiers);
                keys.extend(notes.iter().map(|d| d.commitment));
            }
        }
        self.paths(keys)
    }

    /// Both views must open the same authenticated state. A closed branch
    /// can be expanded only by a matching subtree of the other view.
    pub fn with_paths(&self, other: &Self) -> Option<Self> {
        if self.id != other.id || self.positions != other.positions || self.root() != other.root() {
            return None;
        }
        let mut expanded = self.clone();
        expanded.index.combine(&other.index)?;
        Some(expanded)
    }
}

impl Index {
    // The dictionary already gives an empty subtree the all-zero root.
    // Its one-byte tag is sufficient on sparse wallet paths.
    fn compact_empty(&mut self) {
        match self {
            Self::Closed(root) if *root == [0; 32] => *self = Self::Empty,
            Self::Branch(l, r) => {
                l.compact_empty();
                r.compact_empty();
            }
            _ => (),
        }
    }

    fn combine(&mut self, other: &Self) -> Option<()> {
        match (&mut *self, other) {
            (_, Self::Closed(_)) => (),
            (Self::Closed(_), revealed) => *self = revealed.clone(),
            (Self::Branch(l, r), Self::Branch(a, b)) => {
                l.combine(a)?;
                r.combine(b)?;
            }
            (Self::Page(a), Self::Page(b)) if a == b => (),
            (Self::Empty, Self::Empty) => (),
            _ => return None,
        }
        Some(())
    }
}
