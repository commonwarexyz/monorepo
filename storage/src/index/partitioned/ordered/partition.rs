//! Each translated key has one slot in the tree. Only keys with more than one
//! value need a queue. Keep the queue directory out of single-value partitions
//! because a three-byte prefix creates over 16 million partition headers.
//!
//! ```text
//! translated key    10     20     30
//! first value        a      b      c
//! extra values             [d e]
//! ```

use commonware_utils::bplus_tree::BPlusTree;
use std::collections::{BTreeMap, VecDeque};

pub(super) enum Partition<K, V> {
    Unique(BPlusTree<K, V>),
    WithCollisions(Box<WithCollisions<K, V>>),
}

pub(super) struct WithCollisions<K, V> {
    heads: BPlusTree<K, V>,
    tails: BTreeMap<K, VecDeque<V>>,
}

impl<K, V> Default for Partition<K, V> {
    fn default() -> Self {
        Self::Unique(BPlusTree::new())
    }
}

pub(super) type Values<'a, V> = (&'a V, Option<&'a VecDeque<V>>);

pub(super) fn values<V>((head, tail): Values<'_, V>) -> impl Iterator<Item = &V> {
    std::iter::once(head).chain(tail.into_iter().flatten())
}

impl<K: Ord + Copy, V> Partition<K, V> {
    pub(super) const fn heads(&self) -> &BPlusTree<K, V> {
        match self {
            Self::Unique(heads) => heads,
            Self::WithCollisions(collisions) => &collisions.heads,
        }
    }

    pub(super) const fn heads_mut(&mut self) -> &mut BPlusTree<K, V> {
        match self {
            Self::Unique(heads) => heads,
            Self::WithCollisions(collisions) => &mut collisions.heads,
        }
    }

    /// Read or edit the slot reserved by a live cursor.
    pub(super) fn head_mut(&mut self, key: K, slot: usize) -> &mut V {
        let (_, values) = self.heads_mut().leaf_mut(&key);
        &mut values[slot]
    }

    pub(super) fn for_each_value(&self, f: &mut impl FnMut(&V)) {
        self.heads().for_each_value(&mut *f);
        if let Self::WithCollisions(collisions) = self {
            for tail in collisions.tails.values() {
                tail.iter().for_each(&mut *f);
            }
        }
    }

    pub(super) fn tail(&self, key: K) -> Option<&VecDeque<V>> {
        match self {
            Self::Unique(_) => None,
            Self::WithCollisions(collisions) => collisions.tails.get(&key),
        }
    }

    pub(super) fn tail_mut(&mut self, key: K) -> &mut VecDeque<V> {
        if let Self::Unique(heads) = self {
            *self = Self::WithCollisions(Box::new(WithCollisions {
                heads: std::mem::take(heads),
                tails: BTreeMap::new(),
            }));
        }
        let Self::WithCollisions(collisions) = self else {
            unreachable!()
        };
        collisions.tails.entry(key).or_default()
    }

    /// Drop empty queues and return the tree to the partition header after the
    /// last collision disappears.
    fn prune_tail(&mut self, key: K) -> usize {
        let Self::WithCollisions(collisions) = self else {
            return 0;
        };
        let count = collisions.tails.remove(&key).map_or(0, |tail| tail.len());
        if collisions.tails.is_empty() {
            *self = Self::Unique(std::mem::take(&mut collisions.heads));
        }
        count
    }

    pub(super) fn remove_extra(&mut self, key: K, offset: usize) -> Option<V> {
        let Self::WithCollisions(collisions) = self else {
            return None;
        };
        let tail = collisions.tails.get_mut(&key)?;
        let value = tail.remove(offset);
        if tail.is_empty() {
            self.prune_tail(key);
        }
        value
    }

    pub(super) fn remove(&mut self, key: K) -> Option<usize> {
        self.heads_mut().remove(&key)?;
        Some(1 + self.prune_tail(key))
    }

    pub(super) fn get(&self, key: K) -> Option<Values<'_, V>>
    where
        K: 'static,
    {
        let (_, head) = self.heads().get_with_slot(&key)?;
        Some((head, self.tail(key)))
    }

    /// Batch lookups prefetch the leaf. Binary search avoids the early exit
    /// branch at each key in a short scan.
    pub(super) fn get_prefetched(&self, key: K) -> Option<Values<'_, V>> {
        Some((self.heads().get(&key)?, self.tail(key)))
    }

    fn entry<'a>(&'a self, (key, head): (&K, &'a V)) -> Values<'a, V> {
        (head, self.tail(*key))
    }

    pub(super) fn first(&self) -> Option<Values<'_, V>> {
        Some(self.entry(self.heads().first_key_value()?))
    }

    pub(super) fn last(&self) -> Option<Values<'_, V>> {
        Some(self.entry(self.heads().last_key_value()?))
    }

    pub(super) fn prev_before(&self, key: K) -> Option<Values<'_, V>> {
        Some(self.entry(self.heads().prev_key_value(&key)?))
    }

    pub(super) fn next_after(&self, key: K) -> Option<Values<'_, V>> {
        Some(self.entry(self.heads().next_key_value(&key)?))
    }
}
