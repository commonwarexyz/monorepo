//! An ordered map with separate arrays for keys and values. A lookup searches only
//! keys until it finds the matching slot. An empty map allocates nothing.
//!
//! Each branch stores the minimum key of each child. A key below the first
//! minimum belongs to the leftmost child.
//!
//! ```text
//!             [10          40]
//!              |           |
//!     keys    [10 20 30]  [40 50]
//!     values  [ a  b  c]  [ d  e]
//! ```
//!
//! A full node splits at its median. Deletion merges adjacent nodes or borrows
//! one entry from a sibling, so every non-root node stays at least half full.
//! All leaves have the same depth. Searches and edits take O(log n) time.

mod search;

use crate::prefetch;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};
use core::mem;

/// A B+ tree with one value per key. Keys are copied into branch nodes.
pub struct BPlusTree<K, V> {
    root: Node<K, V>,
}

enum Node<K, V> {
    Leaf { keys: Vec<K>, values: Vec<V> },
    Branch(Vec<(K, Self)>),
}

/// Target at most 4 KiB of payload across the two nodes involved in a split
/// or merge. Round down to match vector growth. Even oversized entries need
/// two slots per leaf and four children per branch to keep the tree balanced.
const fn capacity(width: usize, min: usize) -> usize {
    let slots = 2048 / if width == 0 { 1 } else { width };
    if slots < min { min } else { 1 << slots.ilog2() }
}

impl<K, V> Default for BPlusTree<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> BPlusTree<K, V> {
    /// Create an empty map.
    pub const fn new() -> Self {
        Self {
            root: Node::Leaf {
                keys: Vec::new(),
                values: Vec::new(),
            },
        }
    }

    /// Whether the map contains no entries.
    pub const fn is_empty(&self) -> bool {
        matches!(&self.root, Node::Leaf { keys, .. } if keys.is_empty())
    }

    /// Whether the root is a single leaf, including the empty map.
    pub const fn is_leaf(&self) -> bool {
        matches!(self.root, Node::Leaf { .. })
    }

    /// Return the entry with the smallest key.
    pub fn first_key_value(&self) -> Option<(&K, &V)> {
        self.root.first()
    }

    /// Return the entry with the largest key.
    pub fn last_key_value(&self) -> Option<(&K, &V)> {
        self.root.last()
    }

    /// Prefetch up to `lines` cache lines of the root's children. A single
    /// leaf has no children, so only [Self::prefetch_keys] needs to hint it.
    #[inline]
    pub fn prefetch_children(&self, lines: usize) {
        if let Node::Branch(children) = &self.root {
            prefetch::prefetch_lines(children.as_ptr(), children.len(), lines);
        }
    }
}

impl<K: Ord + Copy, V> BPlusTree<K, V> {
    /// Build a tree from strictly increasing keys and their corresponding values.
    /// A single leaf reuses both allocations. Larger inputs fill the tree from
    /// the leaves up, without inserting individual keys or splitting nodes.
    ///
    /// # Panics
    ///
    /// Panics if the lengths differ or the keys are not strictly increasing.
    pub fn from_sorted(keys: Vec<K>, values: Vec<V>) -> Self {
        assert_eq!(keys.len(), values.len(), "keys and values must align");
        assert!(
            keys.is_sorted_by(|a, b| a < b),
            "keys must strictly increase"
        );

        // A single leaf can take ownership of both arrays.
        let capacity = Node::<K, V>::LEAF_CAPACITY;
        if keys.len() <= capacity {
            return Self {
                root: Node::Leaf { keys, values },
            };
        }

        // Pack the leaves and record their lower bounds.
        let mut keys = keys.into_iter();
        let mut values = values.into_iter();
        let mut level: Vec<_> = node_sizes(keys.len(), capacity)
            .map(|size| {
                let leaf = Node::Leaf {
                    keys: keys.by_ref().take(size).collect(),
                    values: values.by_ref().take(size).collect(),
                };
                (leaf.min_key(), leaf)
            })
            .collect();

        // Group children until one root can hold the level.
        let capacity = Node::<K, V>::BRANCH_CAPACITY;
        while level.len() > capacity {
            let mut children = level.into_iter();
            level = node_sizes(children.len(), capacity)
                .map(|size| {
                    let branch = Node::Branch(children.by_ref().take(size).collect());
                    (branch.min_key(), branch)
                })
                .collect();
        }
        Self {
            root: Node::Branch(level),
        }
    }

    /// Hint the cache lines holding the keys of the leaf that would contain `key`.
    #[inline]
    pub fn prefetch_keys(&self, key: &K) {
        let (keys, _) = self.root.leaf(key);
        prefetch::prefetch_lines(keys.as_ptr(), keys.len(), usize::MAX);
    }

    /// Return the value for `key`, if present.
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        let (keys, values) = self.root.leaf(key);
        Some(&values[keys.binary_search(key).ok()?])
    }

    /// Return the slot and value for `key` in the leaf selected by [Self::leaf_mut].
    /// Inserting or removing a key can invalidate the slot. A static key type
    /// lets the search identify integer keys with native SIMD comparisons.
    #[inline]
    pub fn get_with_slot(&self, key: &K) -> Option<(usize, &V)>
    where
        K: 'static,
    {
        let (keys, values) = self.root.leaf(key);
        let slot = search::find(keys, key)?;
        Some((slot, &values[slot]))
    }

    /// Return a mutable reference to the value for `key`, if present.
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let (keys, values) = self.leaf_mut(key);
        values.get_mut(keys.binary_search(key).ok()?)
    }

    /// Borrow the sorted keys and matching values in the leaf that would contain
    /// `key`. A slot stays valid until the next insertion or removal.
    #[inline]
    pub fn leaf_mut(&mut self, key: &K) -> (&[K], &mut [V]) {
        let mut node = &mut self.root;
        loop {
            match node {
                Node::Leaf { keys, values } => return (keys, values),
                Node::Branch(children) => {
                    let i = Node::child(children, key);
                    node = &mut children[i].1;
                }
            }
        }
    }

    /// Return the entry with the largest key strictly below `key`.
    pub fn prev_key_value(&self, key: &K) -> Option<(&K, &V)> {
        self.root.prev(key)
    }

    /// Return the entry with the smallest key strictly above `key`.
    pub fn next_key_value(&self, key: &K) -> Option<(&K, &V)> {
        self.root.next(key)
    }

    /// Insert a new key and return whether its leaf split. On a duplicate,
    /// return the occupied slot in [Self::leaf_mut] and the unused value.
    /// The slot remains valid until a key is inserted or removed.
    #[inline]
    pub fn try_insert(&mut self, key: K, value: V) -> Result<bool, (usize, V)> {
        // A split that reaches the root adds a level above both siblings.
        let mut sibling = None;
        let split = self.root.insert(key, value, &mut sibling)?;
        if let Some(right) = sibling {
            let left = mem::replace(&mut self.root, Node::Branch(Vec::new()));
            self.root = Node::Branch(vec![(left.min_key(), left), (right.min_key(), right)]);
        }
        Ok(split)
    }

    /// Remove and return the value for `key`, if present.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        // A root with one remaining child can drop a level.
        let value = self.root.remove(key)?;
        if let Node::Branch(children) = &mut self.root
            && children.len() == 1
        {
            self.root = children.pop().unwrap().1;
        }
        Some(value)
    }
}

impl<K, V> Node<K, V> {
    const LEAF_CAPACITY: usize = capacity(size_of::<K>() + size_of::<V>(), 2);
    const BRANCH_CAPACITY: usize = capacity(size_of::<(K, Self)>(), 4);

    fn first(&self) -> Option<(&K, &V)> {
        match self {
            Self::Leaf { keys, values } => keys.first().zip(values.first()),
            Self::Branch(children) => children[0].1.first(),
        }
    }

    fn last(&self) -> Option<(&K, &V)> {
        match self {
            Self::Leaf { keys, values } => keys.last().zip(values.last()),
            Self::Branch(children) => children.last().unwrap().1.last(),
        }
    }

    #[cfg(test)]
    fn for_each_value(&self, f: &mut impl FnMut(&V)) {
        match self {
            Self::Leaf { values, .. } => values.iter().for_each(f),
            Self::Branch(children) => {
                for (_, child) in children {
                    child.for_each_value(f);
                }
            }
        }
    }
}

impl<K: Ord + Copy, V> Node<K, V> {
    fn min_key(&self) -> K {
        match self {
            Self::Leaf { keys, .. } => keys[0],
            Self::Branch(children) => children[0].0,
        }
    }

    /// Find the last child whose minimum is at most `key`. The first child
    /// also accepts keys below the minimum.
    #[inline]
    fn child(children: &[(K, Self)], key: &K) -> usize {
        // The first split leaves just one separator to compare.
        if let [_, (right, _)] = children {
            return usize::from(key >= right);
        }

        // Branches are short. A reverse scan takes one comparison for appends.
        children
            .iter()
            .rposition(|(low, _)| low <= key)
            .unwrap_or(0)
    }

    #[inline]
    fn leaf(&self, key: &K) -> (&[K], &[V]) {
        let mut node = self;
        loop {
            match node {
                Self::Leaf { keys, values } => return (keys, values),
                Self::Branch(children) => node = &children[Self::child(children, key)].1,
            }
        }
    }

    fn prev(&self, key: &K) -> Option<(&K, &V)> {
        match self {
            Self::Leaf { keys, values } => {
                let i = keys.partition_point(|k| k < key).checked_sub(1)?;
                Some((&keys[i], &values[i]))
            }
            Self::Branch(children) => {
                let i = children.partition_point(|(k, _)| k < key).checked_sub(1)?;
                children[i].1.prev(key)
            }
        }
    }

    fn next(&self, key: &K) -> Option<(&K, &V)> {
        match self {
            Self::Leaf { keys, values } => {
                let i = keys.partition_point(|k| k <= key);
                keys.get(i).zip(values.get(i))
            }
            Self::Branch(children) => {
                let i = Self::child(children, key);
                children[i]
                    .1
                    .next(key)
                    .or_else(|| children.get(i + 1)?.1.first())
            }
        }
    }

    /// Pass a new right sibling up to the parent only when this node splits.
    /// The return value tracks whether the leaf split, even if its parent had room.
    #[inline]
    fn insert(&mut self, key: K, value: V, sibling: &mut Option<Self>) -> Result<bool, (usize, V)> {
        match self {
            Self::Leaf { keys, values } => {
                // Sorted and reverse-sorted inserts need no search within the leaf.
                let pos = if keys.first().is_some_and(|first| key < *first) {
                    0
                } else if keys.last().is_some_and(|last| *last < key) {
                    keys.len()
                } else {
                    match keys.binary_search(&key) {
                        Ok(slot) => return Err((slot, value)),
                        Err(pos) => pos,
                    }
                };

                // Split before either vector has to grow past its capacity.
                if keys.len() == Self::LEAF_CAPACITY {
                    let right_keys = split_insert(keys, pos, key);
                    let right_values = split_insert(values, pos, value);
                    *sibling = Some(Self::Leaf {
                        keys: right_keys,
                        values: right_values,
                    });
                    return Ok(true);
                }
                keys.insert(pos, key);
                values.insert(pos, value);
                Ok(false)
            }
            Self::Branch(children) => {
                // Only a new minimum can change the lower bound on the insertion path.
                let front = key < children[0].0;
                let i = if front {
                    0
                } else {
                    Self::child(children, &key)
                };
                let split = children[i].1.insert(key, value, sibling)?;
                if front {
                    children[0].0 = key;
                }
                let Some(right) = sibling.take() else {
                    return Ok(split);
                };

                // Keep the new sibling next to the child that split.
                let entry = (right.min_key(), right);
                if children.len() == Self::BRANCH_CAPACITY {
                    *sibling = Some(Self::Branch(split_insert(children, i + 1, entry)));
                } else {
                    children.insert(i + 1, entry);
                }
                Ok(split)
            }
        }
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        match self {
            Self::Leaf { keys, values } => {
                let i = keys.binary_search(key).ok()?;
                keys.remove(i);
                Some(values.remove(i))
            }
            Self::Branch(children) => {
                let i = Self::child(children, key);
                let child = &mut children[i].1;
                let value = child.remove(key)?;
                let underfull = match child {
                    Self::Leaf { keys, .. } => keys.len() < Self::LEAF_CAPACITY / 2,
                    Self::Branch(nodes) => nodes.len() < Self::BRANCH_CAPACITY / 2,
                };
                if underfull {
                    Self::rebalance(children, i);
                } else {
                    children[i].0 = child.min_key();
                }
                Some(value)
            }
        }
    }

    /// Prefer the right sibling, except at the right edge. Both siblings are at
    /// the same depth, so they always have the same node type.
    fn rebalance(children: &mut Vec<(K, Self)>, i: usize) {
        let i = i.min(children.len() - 2);
        let (left, right) = children.split_at_mut(i + 1);
        let (low, a) = &mut left[i];
        let (high, b) = &mut right[0];

        // At exactly one node's capacity, borrowing leaves both siblings half
        // full. Merging would force the next insertion to split them again.
        let merge = match (&mut *a, &mut *b) {
            (
                Self::Leaf {
                    keys: ak,
                    values: av,
                },
                Self::Leaf {
                    keys: bk,
                    values: bv,
                },
            ) => {
                let merge = ak.len() + bk.len() < Self::LEAF_CAPACITY;
                balance(ak, bk, merge);
                balance(av, bv, merge);
                merge
            }
            (Self::Branch(a), Self::Branch(b)) => {
                let merge = a.len() + b.len() < Self::BRANCH_CAPACITY;
                balance(a, b, merge);
                merge
            }
            _ => unreachable!("siblings must have the same depth"),
        };

        // A merge empties the right sibling. Borrowing changes its minimum.
        *low = a.min_key();
        if merge {
            children.remove(i + 1);
        } else {
            *high = b.min_key();
        }
    }
}

/// Spread a level over the fewest possible nodes. Sharing the remainder
/// across nodes keeps even the last node at least half full.
fn node_sizes(len: usize, capacity: usize) -> impl Iterator<Item = usize> {
    let count = len.div_ceil(capacity);
    let size = len / count;
    let extra = len % count;
    (0..count).map(move |i| size + usize::from(i < extra))
}

/// Split a full vector and insert into the half containing the vacant slot.
fn split_insert<T>(left: &mut Vec<T>, pos: usize, value: T) -> Vec<T> {
    let mid = left.len() / 2;
    if pos < mid {
        let right = left.split_off(mid);
        left.insert(pos, value);
        return right;
    }

    // Allocate the right sibling at full capacity to avoid growing it during
    // this insert. Place the new entry while moving the suffix only once.
    let mut right = Vec::with_capacity(left.len());
    let mut suffix = left.drain(mid..);
    right.extend(suffix.by_ref().take(pos - mid));
    right.push(value);
    right.extend(suffix);
    right
}

/// A deletion leaves one sibling exactly one entry short.
fn balance<T>(left: &mut Vec<T>, right: &mut Vec<T>, merge: bool) {
    if merge {
        left.append(right);
    } else if left.len() < right.len() {
        left.push(right.remove(0));
    } else {
        right.insert(0, left.pop().unwrap());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng;
    use core::ops::Bound::{Excluded, Unbounded};
    use rand::seq::SliceRandom;
    use std::collections::BTreeMap;

    /// Verify the bounds on every node, exact routing keys and equal leaf depths.
    fn check_node(node: &Node<u32, u64>, root: bool) -> usize {
        match node {
            Node::Leaf { keys, values } => {
                let max = Node::<u32, u64>::LEAF_CAPACITY;
                let min = if root { 0 } else { max / 2 };
                assert!((min..=max).contains(&keys.len()));
                assert_eq!(keys.len(), values.len());
                assert!(keys.is_sorted_by(|a, b| a < b));
                0
            }
            Node::Branch(children) => {
                let max = Node::<u32, u64>::BRANCH_CAPACITY;
                let min = if root { 2 } else { max / 2 };
                assert!((min..=max).contains(&children.len()));
                let mut depth = None;
                let mut last = None;
                for (key, child) in children {
                    assert_eq!(key, child.first().unwrap().0);
                    assert!(last.is_none_or(|prev| prev < key));
                    last = Some(child.last().unwrap().0);
                    let height = check_node(child, false);
                    assert_eq!(*depth.get_or_insert(height), height);
                }
                depth.unwrap() + 1
            }
        }
    }

    /// Check ordered scans and strict neighbors for both hits and gaps.
    fn check_map(tree: &BPlusTree<u32, u64>, expected: &BTreeMap<u32, u64>, end: u32) {
        assert_eq!(tree.is_empty(), expected.is_empty());
        assert_eq!(tree.first_key_value(), expected.first_key_value());
        assert_eq!(tree.last_key_value(), expected.last_key_value());
        let mut values = expected.values();
        tree.root
            .for_each_value(&mut |v| assert_eq!(Some(v), values.next()));
        assert_eq!(values.next(), None);

        // A cursor must be able to reuse the returned slot in the same leaf.
        for key in 0..=end {
            assert_eq!(tree.get(&key), expected.get(&key));
            let found = tree.get_with_slot(&key);
            assert_eq!(found.map(|(_, value)| value), expected.get(&key));
            if let Some((slot, _)) = found {
                assert_eq!(tree.root.leaf(&key).0[slot], key);
            }
            assert_eq!(tree.prev_key_value(&key), expected.range(..key).next_back());
            assert_eq!(
                tree.next_key_value(&key),
                expected.range((Excluded(key), Unbounded)).next()
            );
        }
    }

    #[test]
    fn test_from_sorted() {
        let leaf = Node::<u32, u64>::LEAF_CAPACITY;
        let branch = Node::<u32, u64>::BRANCH_CAPACITY;
        // Bulk loading adds a level only when the previous one is full.
        for (n, depth) in [
            (0, 0),
            (1, 0),
            (leaf, 0),
            (leaf + 1, 1),
            (leaf * branch, 1),
            (leaf * branch + 1, 2),
        ] {
            let n = u32::try_from(n).unwrap();
            let keys = (0..n).collect();
            let values = (0..n).map(u64::from).collect();
            let mut tree = BPlusTree::from_sorted(keys, values);
            let mut expected = (0..n).map(|k| (k, u64::from(k))).collect();
            assert_eq!(check_node(&tree.root, true), depth);
            check_map(&tree, &expected, n);

            // Bulk-loaded nodes must also tolerate splits and merges.
            tree.try_insert(n, u64::from(n)).unwrap();
            expected.insert(n, u64::from(n));
            for key in (0..=n).step_by(2) {
                assert_eq!(tree.remove(&key), expected.remove(&key));
            }
            check_node(&tree.root, true);
            check_map(&tree, &expected, n);
        }
    }

    #[test]
    #[should_panic(expected = "keys must strictly increase")]
    fn test_from_sorted_rejects_duplicates() {
        BPlusTree::from_sorted(vec![1, 1], vec![2, 3]);
    }

    #[test]
    #[should_panic(expected = "keys and values must align")]
    fn test_from_sorted_rejects_misaligned_values() {
        BPlusTree::from_sorted(vec![1, 2], vec![3]);
    }

    #[test]
    fn test_sliding_window_keeps_two_leaves() {
        let capacity = Node::<u32, u64>::LEAF_CAPACITY as u32;
        let mut tree = BPlusTree::new();
        for key in 0..=capacity {
            tree.try_insert(key, u64::from(key)).unwrap();
        }

        // Deleting the minimum and appending a new maximum should keep both leaves.
        for key in 0..capacity {
            assert_eq!(tree.remove(&key), Some(u64::from(key)));
            assert_eq!(check_node(&tree.root, true), 1);
            let next = key + capacity + 1;
            assert!(!tree.try_insert(next, u64::from(next)).unwrap());
        }

        // Once the two leaves hold less than one leaf's capacity, they merge.
        assert_eq!(tree.remove(&capacity), Some(u64::from(capacity)));
        assert_eq!(tree.remove(&(capacity + 1)), Some(u64::from(capacity + 1)));
        assert_eq!(check_node(&tree.root, true), 0);
    }

    #[test]
    fn test_borrow_then_merge_branches() {
        let half = Node::<u32, u64>::LEAF_CAPACITY / 2;
        let fanout = Node::<u32, u64>::BRANCH_CAPACITY;
        let mut tree = BPlusTree::new();
        for key in 0..u32::try_from((fanout + 1) * half + 1).unwrap() {
            tree.try_insert(key, u64::from(key)).unwrap();
        }
        assert_eq!(check_node(&tree.root, true), 2);

        // The first leaf merge leaves exactly one branch's worth of children.
        // The next leaf merge leaves one fewer and collapses the root.
        assert_eq!(tree.remove(&0), Some(0));
        assert_eq!(check_node(&tree.root, true), 2);
        for key in 1..=half as u32 {
            assert_eq!(tree.remove(&key), Some(u64::from(key)));
        }
        assert_eq!(check_node(&tree.root, true), 1);
    }

    #[test]
    fn test_split_and_merge() {
        let mut rng = test_rng();
        let n = Node::<u32, u64>::LEAF_CAPACITY * (Node::<u32, u64>::BRANCH_CAPACITY + 1);
        let end = u32::try_from(n * 2).unwrap();
        for order in 0..3 {
            // Each order forces both leaf and branch splits. Odd keys stay vacant.
            let mut keys: Vec<_> = (0..end).step_by(2).collect();
            match order {
                0 => {}
                1 => keys.reverse(),
                _ => keys.shuffle(&mut rng),
            }
            let mut tree = BPlusTree::new();
            let mut expected = BTreeMap::new();
            for &key in &keys {
                let value = u64::from(key) + 1;
                tree.try_insert(key, value).unwrap();
                expected.insert(key, value);
            }
            assert!(check_node(&tree.root, true) >= 2);
            check_map(&tree, &expected, end);

            // Remove keys from both edges and the interior, including branch minima.
            for (i, &key) in keys.iter().enumerate() {
                assert_eq!(tree.remove(&key), expected.remove(&key));
                assert_eq!(tree.remove(&key), None);
                if i % Node::<u32, u64>::LEAF_CAPACITY == 0 {
                    check_node(&tree.root, true);
                }
                if i == n / 2 {
                    check_map(&tree, &expected, end);

                    // Insert into gaps left by deletion before continuing the drain.
                    for &old in &keys[..i] {
                        let new = old + 1;
                        tree.try_insert(new, u64::from(old)).unwrap();
                        expected.insert(new, u64::from(old));
                    }
                    check_node(&tree.root, true);
                    check_map(&tree, &expected, end);
                    for &old in keys[..i].iter().rev() {
                        assert_eq!(tree.remove(&(old + 1)), expected.remove(&(old + 1)));
                    }
                }
            }
            assert!(tree.is_leaf());
            check_map(&tree, &expected, 1);
        }
    }

    #[test]
    fn test_duplicate_in_full_leaf() {
        // A duplicate returns the unused value without splitting or replacing anything.
        let mut tree = BPlusTree::new();
        let n = Node::<u32, String>::LEAF_CAPACITY as u32;
        for key in 0..n {
            assert!(!tree.try_insert(key, key.to_string()).unwrap());
        }
        assert_eq!(
            tree.try_insert(0, "unused".to_string()).unwrap_err(),
            (0, "unused".to_string())
        );
        assert_eq!(tree.get(&0).unwrap(), "0");
        assert!(tree.is_leaf());

        // Move a non-Copy value across a split, edit it and drain the map.
        assert!(tree.try_insert(n, n.to_string()).unwrap());
        let (slot, unused) = tree.try_insert(n, "unused".to_string()).unwrap_err();
        assert_eq!(unused, "unused");
        assert_eq!(tree.leaf_mut(&n).0[slot], n);
        tree.get_mut(&(n - 1)).unwrap().push('!');
        assert_eq!(tree.remove(&(n - 1)).unwrap(), format!("{}!", n - 1));
        for key in 0..=n {
            tree.remove(&key);
        }
        assert!(tree.is_empty());
    }

    #[test]
    fn test_entry_sizes() {
        // Zero-sized types need no allocation. Oversized values must still split.
        let mut empty = BPlusTree::new();
        assert_eq!(empty.try_insert((), ()), Ok(false));
        assert_eq!(empty.try_insert((), ()), Err((0, ())));
        assert_eq!(empty.remove(&()), Some(()));
        let mut wide = BPlusTree::new();
        for key in [u8::MAX, 0, 1] {
            assert_eq!(wide.try_insert(key, [key; 4096]), Ok(key == 1));
        }
        assert_eq!(wide.prev_key_value(&u8::MAX).unwrap().0, &1);
        assert_eq!(wide.next_key_value(&0).unwrap().0, &1);
        assert_eq!(wide.remove(&0), Some([0; 4096]));
        assert!(!wide.is_leaf());
        assert_eq!(wide.remove(&1), Some([1; 4096]));
        assert!(wide.is_leaf());
    }
}
