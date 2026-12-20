//! A copy-on-write radix map for `u64` keys.

#[cfg(not(feature = "std"))]
use alloc::sync::Arc;
#[cfg(feature = "std")]
use std::sync::Arc;

/// Bits of a key consumed by each node.
const BITS: u32 = 5;

/// Slots per node. Updating a shared node copies its child references or clones its leaf values.
const FANOUT: usize = 1 << BITS;

/// A [Map] copies a shared node before changing it.
///
/// Each node already lives behind an [Arc]. Keeping both variants inline avoids a second pointer
/// lookup at each level.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum Node<T> {
    /// Children by the key bits of this node's level.
    Branch([Option<Arc<Self>>; FANOUT]),
    /// Values by the lowest bits of the key.
    Leaf([Option<T>; FANOUT]),
}

/// A radix map keyed by `u64`. Clones share unchanged subtrees.
///
/// Cloning a populated map increments one reference count. Updating a key copies only
/// shared nodes on its path, including the values in a shared leaf. Use [`Arc`] for
/// values that are expensive to clone.
///
/// ```text
/// clone and map share all nodes         map.insert(0x41, v) copied the path to 0x41
///
/// clone    map                          clone          map
///     \    /                              |             |
///      root                              root          root'
///     /    \                            /    \        /    \
///  leaf0   leaf2                     leaf0   leaf2    |    leaf2' (holds v)
///                                       \_____________/
/// ```
///
/// The tree grows with the largest key and has at most 13 levels.
///
/// # Examples
///
/// ```
/// use commonware_utils::radix::Map;
///
/// let mut map = Map::new();
/// map.insert(41, "a");
/// map.insert(42, "b");
/// let snapshot = map.clone();
///
/// map.remove_below(42);
/// map.insert(42, "c");
/// assert_eq!(map.get(41), None);
/// assert_eq!(map.get(42), Some(&"c"));
/// assert_eq!(snapshot.get(41), Some(&"a"));
/// assert_eq!(snapshot.get(42), Some(&"b"));
/// ```
pub struct Map<T> {
    root: Option<Arc<Node<T>>>,

    /// Levels of nodes under `root`, counting the leaves. The root covers keys below
    /// `FANOUT^levels`.
    levels: u32,
}

impl<T> Clone for Map<T> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            levels: self.levels,
        }
    }
}

impl<T> Default for Map<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Map<T> {
    /// Creates an empty map without allocating.
    pub const fn new() -> Self {
        Self {
            root: None,
            levels: 1,
        }
    }

    /// Slot of `key` in a node `level` levels above the leaves.
    const fn slot(key: u64, level: u32) -> usize {
        (key >> (level * BITS)) as usize & (FANOUT - 1)
    }

    /// Whether a root over `levels` levels covers `key`.
    const fn covers(levels: u32, key: u64) -> bool {
        levels * BITS >= u64::BITS || key >> (levels * BITS) == 0
    }

    /// Returns the value at `key`, if any.
    pub fn get(&self, key: u64) -> Option<&T> {
        if !Self::covers(self.levels, key) {
            return None;
        }
        let mut node = self.root.as_deref()?;
        let mut level = self.levels - 1;
        loop {
            match node {
                Node::Branch(children) => {
                    node = children[Self::slot(key, level)].as_deref()?;
                    level -= 1;
                }
                Node::Leaf(values) => return values[Self::slot(key, 0)].as_ref(),
            }
        }
    }
}

impl<T: Clone> Map<T> {
    /// Stores `value` at `key` and returns the previous value, if any.
    pub fn insert(&mut self, key: u64, value: T) -> Option<T> {
        self.place(key).replace(value)
    }

    /// Returns a mutable reference to the value at `key`, calling `default` only if absent.
    pub fn get_or_insert_with(&mut self, key: u64, default: impl FnOnce() -> T) -> &mut T {
        self.place(key).get_or_insert_with(default)
    }

    /// Find the slot for `key`, creating missing nodes and copying shared nodes along its path.
    fn place(&mut self, key: u64) -> &mut Option<T> {
        // Add levels above the root until it covers the key. An empty map starts over from
        // one level.
        if self.root.is_none() {
            self.levels = 1;
        }
        while !Self::covers(self.levels, key) {
            if let Some(root) = self.root.take() {
                let mut children = [const { None }; FANOUT];
                children[0] = Some(root);
                self.root = Some(Arc::new(Node::Branch(children)));
            }
            self.levels += 1;
        }

        // Walk down to the leaf of the key.
        let mut level = self.levels - 1;
        let mut link = &mut self.root;
        loop {
            let node = link.get_or_insert_with(|| {
                Arc::new(if level == 0 {
                    Node::Leaf([const { None }; FANOUT])
                } else {
                    Node::Branch([const { None }; FANOUT])
                })
            });
            match Arc::make_mut(node) {
                Node::Branch(children) => {
                    link = &mut children[Self::slot(key, level)];
                    level -= 1;
                }
                Node::Leaf(values) => return &mut values[Self::slot(key, 0)],
            }
        }
    }

    /// Removes all keys strictly below `bound`.
    ///
    /// Only the path to `bound` needs copying. Unlinking a subtree drops its nodes
    /// and values when this map owns their last references.
    ///
    /// ```text
    ///                  root
    ///        /     /    |     \      \
    ///       x     x   node     .      .      x: unlinked subtree
    ///                / | \                   .: untouched
    ///               x  x  .
    ///                     ^ bound
    /// ```
    pub fn remove_below(&mut self, bound: u64) {
        if !Self::covers(self.levels, bound) {
            self.root = None;
            return;
        }
        Self::remove_below_under(&mut self.root, bound, self.levels - 1);
    }

    /// Removes the keys below `bound` under `link`, whose node is `level` levels above the
    /// leaves and spans `bound`. Clears `link` if that leaves the node empty.
    fn remove_below_under(link: &mut Option<Arc<Node<T>>>, bound: u64, level: u32) {
        let Some(node) = link else {
            return;
        };
        let slot = Self::slot(bound, level);
        let empty = match Arc::make_mut(node) {
            Node::Branch(children) => {
                children[..slot].fill(None);

                // A child that starts at the bound holds nothing below it.
                if bound & ((1 << (level * BITS)) - 1) != 0 {
                    Self::remove_below_under(&mut children[slot], bound, level - 1);
                }
                children[slot..].iter().all(Option::is_none)
            }
            Node::Leaf(values) => {
                values[..slot].fill(None);
                values[slot..].iter().all(Option::is_none)
            }
        };
        if empty {
            *link = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestRng;
    use rand::RngExt as _;
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::atomic::{AtomicUsize, Ordering},
    };

    /// Keys near node boundaries and at both ends of the key space.
    const KEYS: [u64; 9] = [0, 1, 31, 32, 1023, 1024, 0xDEAD_BEEF, 1 << 60, u64::MAX];

    /// A value that counts how often it is cloned.
    struct Counted(Arc<AtomicUsize>);

    impl Clone for Counted {
        fn clone(&self) -> Self {
            self.0.fetch_add(1, Ordering::Relaxed);
            Self(self.0.clone())
        }
    }

    #[test]
    fn test_map_insert_get() {
        let mut map = Map::new();
        for key in KEYS {
            assert!(map.get(key).is_none());
        }
        for key in KEYS {
            assert_eq!(map.insert(key, key), None);
        }
        for key in KEYS {
            assert_eq!(map.get(key), Some(&key));
            assert_eq!(map.insert(key, !key), Some(key));
            assert_eq!(map.get(key), Some(&!key));
        }
        assert!(map.get(33).is_none());

        // A value is created once and changed in place afterwards, unseen by a clone.
        let clone = map.clone();
        *map.get_or_insert_with(33, || 1) += 1;
        *map.get_or_insert_with(33, || 9) += 1;
        assert_eq!(map.get(33), Some(&3));
        assert!(clone.get(33).is_none());
    }

    #[test]
    fn test_map_remove_below() {
        let mut map = Map::new();
        for key in KEYS {
            map.insert(key, key);
        }

        // Each bound removes exactly the keys below it, including a bound that starts a node
        // and one past every key but the widest.
        for bound in [0, 1, 32, 1000, 1024, 1 << 40, (1 << 60) + 1, u64::MAX] {
            map.remove_below(bound);
            for key in KEYS {
                assert_eq!(
                    map.get(key).is_some(),
                    key >= bound,
                    "key {key} bound {bound}"
                );
            }
        }

        // A bound the root does not cover empties the map. An emptied map holds no nodes and
        // accepts keys again.
        let mut map = Map::new();
        for key in 0..3 * FANOUT as u64 {
            map.insert(key, key);
        }
        map.remove_below(1 << 20);
        assert!(map.root.is_none());
        for key in 0..3 * FANOUT as u64 {
            map.insert(key, key);
        }
        map.remove_below(3 * FANOUT as u64);
        assert!(map.root.is_none());
        assert_eq!(map.insert(3, 8), None);
        assert_eq!(map.get(3), Some(&8));
        assert_eq!(map.levels, 1);
    }

    #[test]
    fn test_map_clone_is_frozen() {
        // Each round changes the map and keeps a clone with the contents expected of it.
        let mut rng = TestRng::new(7);
        let mut map = Map::new();
        let mut expected = BTreeMap::new();
        let mut keys = BTreeSet::new();
        let mut clones = Vec::new();
        for round in 0..512u64 {
            let key = match round % 3 {
                0 => rng.random_range(0..64),
                1 => rng.random_range(0..4096),
                _ => rng.random(),
            };
            if rng.random_bool(0.1) {
                map.remove_below(key);
                expected = expected.split_off(&key);
            } else {
                keys.insert(key);
                assert_eq!(map.insert(key, round), expected.insert(key, round));
            }
            clones.push((map.clone(), expected.clone()));
        }

        // Check every key ever inserted, including keys absent at capture.
        for (clone, expected) in &clones {
            for key in &keys {
                assert_eq!(clone.get(*key), expected.get(key));
            }
        }
    }

    #[test]
    fn test_map_insert_copies_only_shared_path() {
        let mut map = Map::new();
        for key in 0..(FANOUT * FANOUT) as u64 {
            map.insert(key, key);
        }
        let clone = map.clone();
        map.insert(0, 1);

        // The root and the path to key 0 were copied. Every other subtree is still shared.
        let (Some(Node::Branch(ours)), Some(Node::Branch(theirs))) =
            (map.root.as_deref(), clone.root.as_deref())
        else {
            panic!("root must be a branch");
        };
        assert!(!Arc::ptr_eq(
            ours[0].as_ref().unwrap(),
            theirs[0].as_ref().unwrap()
        ));
        for slot in 1..FANOUT {
            assert!(Arc::ptr_eq(
                ours[slot].as_ref().unwrap(),
                theirs[slot].as_ref().unwrap()
            ));
        }
        assert_eq!(clone.get(0), Some(&0));
        assert_eq!(map.get(0), Some(&1));
    }

    #[test]
    fn test_map_remove_below_copies_one_path() {
        // Four levels of nodes, all shared with a clone.
        let fanout = FANOUT as u64;
        let span = fanout * fanout * fanout;
        let copies = Arc::new(AtomicUsize::new(0));
        let mut map = Map::new();
        for key in 0..3 * span {
            map.insert(key, Counted(copies.clone()));
        }
        assert_eq!(map.levels, 4);
        let clone = map.clone();
        copies.store(0, Ordering::Relaxed);

        // A bound inside a leaf copies that leaf and no other, however many leaves lie below
        // the bound.
        let bound = 2 * span + 5 * fanout + 1;
        map.remove_below(bound);
        assert_eq!(copies.load(Ordering::Relaxed), FANOUT);
        assert!(map.get(bound - 1).is_none());
        assert!(map.get(bound).is_some());

        // A bound that starts a leaf copies no leaf.
        copies.store(0, Ordering::Relaxed);
        let bound = 2 * span + 9 * fanout;
        map.remove_below(bound);
        assert_eq!(copies.load(Ordering::Relaxed), 0);
        assert!(map.get(bound - 1).is_none());

        // Leaves past the bound are still shared, and the clone kept every key.
        assert!(std::ptr::eq(
            map.get(bound).unwrap(),
            clone.get(bound).unwrap()
        ));
        assert!(clone.get(0).is_some());
        assert!(clone.get(bound - 1).is_some());
    }
}
