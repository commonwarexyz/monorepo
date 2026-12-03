//! The chain of values associated with a translated key, and the cursor and iterator over it.
//!
//! The chain is the entry's inline value followed by the key's overflow values in reverse order
//! (newest first). This file has no dependencies: the maps that hold the chain and the metrics the
//! cursor updates are reached through [`IndexEntry`], [`OverflowMap`] and [`Tally`], so
//! `verification/qmdb` compiles it unchanged and proves in Lean that lookups through it find every
//! value of a translated key, whatever keys collide there.
//!
//! The code avoids `Option::as_ref`, `Option::as_mut` and `&self` methods on [`Cursor`], which
//! Aeneas does not translate.

// Explicit matches keep the code in the subset Aeneas translates.
#![allow(clippy::option_if_let_else, clippy::len_zero)]

use alloc::vec::Vec;

/// An occupied entry in an index's map, abstracting over the hash- and tree-map entry types so
/// the shared [Cursor] can operate on either.
pub trait IndexEntry<V: Send + Sync>: Send + Sync {
    /// The translated key type of the entry.
    type Key: Copy;

    /// Returns the entry's translated key.
    fn key(&self) -> Self::Key;

    /// Returns the entry's inline value.
    fn get(&self) -> &V;

    /// Returns a mutable reference to the entry's inline value.
    fn get_mut(&mut self) -> &mut V;

    /// Removes the entry from the map.
    fn remove(self);
}

/// The overflow values of every translated key in an index.
pub trait OverflowMap<K, V> {
    /// Whether no key has overflow values.
    fn is_empty(&self) -> bool;

    /// Removes and returns the overflow values of `key`, oldest first (empty if it has none).
    fn take(&mut self, key: &K) -> Vec<V>;

    /// Stores `chain`, which is not empty, as the overflow values of `key`.
    fn put(&mut self, key: K, chain: Vec<V>);

    /// The overflow values of `key`, oldest first (empty if it has none).
    fn chain(&self, key: &K) -> &[V];
}

/// The metrics a [Cursor] updates.
pub trait Tally {
    /// A value was added to the index.
    fn item_added(&self);

    /// A value was removed from the index.
    fn item_removed(&self);

    /// A translated key, whose last value was removed, left the index.
    fn key_removed(&self);
}

/// Identifies one value in the chain of values associated with a translated key.
#[derive(Clone, Copy)]
enum Position {
    /// The value stored inline in the index's map.
    Head,
    /// The value at this index of the key's overflow vector. Iteration visits overflow values
    /// from the highest index down to 0.
    Overflow(usize),
}

/// Position of the [Cursor] within the chain of values owned by its entry.
#[derive(Clone, Copy)]
enum State {
    /// Before first `next()` call, or immediately after `insert()`/`delete()`.
    ///
    /// `from` is the position the next `next()` will step from; `None` means start at the head.
    NeedNext { from: Option<Position> },
    /// `next()` returned the value at `pos`; `update()`/`delete()`/`insert()` are valid.
    Active { pos: Position },
    /// `next()` returned `None`; only `insert()` (which appends) is valid.
    Done,
    /// The sole element was deleted; the entry is removed by [`Cursor::finish`].
    EntryRemoved,
}

/// A cursor that traverses and mutates the chain of values associated with a translated key: the
/// entry's inline value followed by the key's overflow values in reverse order.
///
/// The first cursor operation that needs the key's overflow values removes them from the overflow
/// map and operates on them directly, avoiding a map probe per operation. [`Cursor::finish`], which
/// the index's cursor calls on drop, reinstalls any remaining values. Operations that never advance
/// past the inline value (e.g. find-then-update) never touch the overflow map.
///
/// Invariants:
/// - `entry` holds the inline value and keeps it exclusively borrowed for the cursor's lifetime.
/// - Any [`Position::Overflow`] index stored in `state` is within bounds of the taken values
///   (a position past the head is only reachable after the chain is taken; [`State::NeedNext`]
///   may hold the index of a just-deleted slot, which is only ever stepped down from, never
///   read).
/// - [`State::EntryRemoved`] implies the chain was taken and is empty.
pub struct Cursor<'a, V: Send + Sync, E: IndexEntry<V>, O: OverflowMap<E::Key, V>, M: Tally> {
    // The occupied index entry holding the inline value (and its key) while the cursor exists.
    entry: Option<E>,
    // The overflow values for all keys in the index, used to take and reinstall `chain`.
    overflow: &'a mut O,
    // The key's overflow values; `None` until first needed.
    taken: Option<Vec<V>>,
    // The current position/state of the cursor.
    state: State,
    // Metrics.
    tally: M,
}

impl<'a, V: Send + Sync, E: IndexEntry<V>, O: OverflowMap<E::Key, V>, M: Tally>
    Cursor<'a, V, E, O, M>
{
    /// Creates a new [Cursor] from an occupied index entry.
    #[inline]
    pub const fn new(entry: E, overflow: &'a mut O, tally: M) -> Self {
        Self {
            entry: Some(entry),
            overflow,
            taken: None,
            state: State::NeedNext { from: None },
            tally,
        }
    }

    /// The entry's translated key.
    #[inline]
    fn key(&mut self) -> E::Key {
        match &self.entry {
            Some(entry) => entry.key(),
            None => panic!("no active item in Cursor"),
        }
    }

    /// Sets the entry's inline value.
    #[inline]
    fn set_head(&mut self, v: V) {
        match &mut self.entry {
            Some(entry) => *entry.get_mut() = v,
            None => panic!("no active item in Cursor"),
        }
    }

    /// Takes the key's overflow chain from the overflow map on first use, and returns its length.
    fn take_chain(&mut self) -> usize {
        match &self.taken {
            Some(chain) => chain.len(),
            None => {
                let chain = if self.overflow.is_empty() {
                    Vec::new()
                } else {
                    let key = self.key();
                    self.overflow.take(&key)
                };
                let len = chain.len();
                self.taken = Some(chain);
                len
            }
        }
    }

    /// Advances to the next value in the chain and returns it, or `None` past the last one.
    #[inline]
    pub fn next(&mut self) -> Option<&V> {
        let from = match self.state {
            State::Done | State::EntryRemoved => return None,
            State::NeedNext { from } => from,
            State::Active { pos } => Some(pos),
        };

        // Derive the next position from `from`, or start at the head when `from` is `None`.
        let next = match from {
            None => Position::Head,
            Some(Position::Head) => match self.take_chain() {
                0 => {
                    self.state = State::Done;
                    return None;
                }
                len => Position::Overflow(len - 1),
            },
            Some(Position::Overflow(0)) => {
                self.state = State::Done;
                return None;
            }
            Some(Position::Overflow(i)) => Position::Overflow(i - 1),
        };

        self.state = State::Active { pos: next };
        match next {
            Position::Head => match &self.entry {
                Some(entry) => Some(entry.get()),
                None => None,
            },
            Position::Overflow(i) => match &self.taken {
                Some(chain) => Some(&chain[i]),
                None => None,
            },
        }
    }

    /// Replaces the value `next()` returned.
    #[inline]
    pub fn update(&mut self, v: V) {
        match self.state {
            State::NeedNext { .. } => panic!("must call Cursor::next()"),
            State::Done | State::EntryRemoved => panic!("no active item in Cursor"),
            State::Active {
                pos: Position::Head,
            } => self.set_head(v),
            State::Active {
                pos: Position::Overflow(i),
            } => match &mut self.taken {
                Some(chain) => chain[i] = v,
                None => panic!("no active item in Cursor"),
            },
        }
    }

    /// Inserts `v` after the value `next()` returned, or at the end once `next()` returned
    /// `None`.
    pub fn insert(&mut self, v: V) {
        match self.state {
            State::NeedNext { .. } => panic!("must call Cursor::next()"),
            State::Active { pos } => {
                self.tally.item_added();
                // Insert immediately after the current position in iteration order. Iteration
                // visits overflow values from the highest index down, so the slot after the head
                // is the end of the vector, and the slot after `Overflow(i)` is index `i` (which
                // shifts the current value up by one).
                let len = self.take_chain();
                let at = match pos {
                    Position::Head => len,
                    Position::Overflow(i) => i,
                };
                if let Some(chain) = &mut self.taken {
                    insert_at(chain, at, v);
                }
                // Step from the inserted value so next() returns the element after it.
                self.state = State::NeedNext {
                    from: Some(Position::Overflow(at)),
                };
            }
            State::EntryRemoved => {
                // Re-populate the entry that was emptied by delete.
                self.tally.item_added();
                self.set_head(v);
                self.state = State::Done;
            }
            State::Done => {
                // Append to the end of the iteration order (index 0 of the overflow vector).
                self.tally.item_added();
                self.take_chain();
                if let Some(chain) = &mut self.taken {
                    insert_at(chain, 0, v);
                }
            }
        }
    }

    /// Removes the value `next()` returned.
    pub fn delete(&mut self) {
        let pos = match self.state {
            State::NeedNext { .. } => panic!("must call Cursor::next()"),
            State::Done | State::EntryRemoved => panic!("no active item in Cursor"),
            State::Active { pos } => pos,
        };
        self.tally.item_removed();

        match pos {
            Position::Head => {
                self.take_chain();
                let promoted = match &mut self.taken {
                    Some(chain) => chain.pop(),
                    None => None,
                };
                match promoted {
                    Some(promoted) => {
                        // Promote the newest overflow value (the next value in iteration order)
                        // into the head position, so the following next() revisits the head.
                        self.set_head(promoted);
                        self.state = State::NeedNext { from: None };
                    }
                    // Sole element deleted.
                    None => self.state = State::EntryRemoved,
                }
            }
            Position::Overflow(i) => {
                if let Some(chain) = &mut self.taken {
                    chain.remove(i);
                }
                // Step from the deleted slot so next() returns the element after it.
                self.state = State::NeedNext {
                    from: Some(Position::Overflow(i)),
                };
            }
        }
    }

    /// Takes the entry out of a cursor that [`Self::finish`] has written back, or `None` if its
    /// last value was deleted. The proofs about the cursor read the inline value through it.
    #[allow(dead_code)]
    pub const fn take_entry(&mut self) -> Option<E> {
        self.entry.take()
    }

    /// Writes the cursor's changes back to the index: removes the entry if its last value was
    /// deleted, and otherwise reinstalls the key's remaining overflow values. Calling it again does
    /// nothing.
    pub fn finish(&mut self) {
        if matches!(self.state, State::EntryRemoved) {
            self.tally.key_removed();
            self.state = State::Done;
            if let Some(entry) = self.entry.take() {
                entry.remove();
            }
        } else if let Some(chain) = self.taken.take() {
            // Reinstall the key's remaining overflow values.
            if chain.len() != 0 {
                let key = self.key();
                self.overflow.put(key, chain);
            }
        }
    }
}

/// Inserts `v` at index `at` of `chain`, which must be at most its length.
///
/// Aeneas's model of `Vec::insert` rejects `at == len`, which Rust accepts, so the end is reached
/// with `push`.
#[inline]
fn insert_at<V>(chain: &mut Vec<V>, at: usize, v: V) {
    if at == chain.len() {
        chain.push(v);
    } else {
        chain.insert(at, v);
    }
}

/// Iterates over all values associated with a translated key, newest first: the inline head
/// value, then any overflow values in reverse insertion order.
///
/// The overflow map is probed lazily, only when iteration advances past the head value. Callers
/// that consume just the first value (e.g. existence checks) never touch the overflow map.
pub struct Values<'a, K, V, O: OverflowMap<K, V>> {
    head: Option<&'a V>,
    overflow: &'a O,
    key: K,
    // The key's overflow values once probed, and how many of them remain to visit.
    rest: Option<&'a [V]>,
    left: usize,
}

impl<'a, K, V, O: OverflowMap<K, V>> Values<'a, K, V, O> {
    /// Creates a [Values] iterator from a key's optional inline value and the index's overflow
    /// map. If `head` is `None` (the key is absent), the iterator is empty and the overflow map
    /// is never probed.
    pub const fn new(head: Option<&'a V>, overflow: &'a O, key: K) -> Self {
        let chain: Option<&'a [V]> = match head {
            Some(_) => None,
            None => Some(&[]),
        };
        Self {
            head,
            overflow,
            key,
            rest: chain,
            left: 0,
        }
    }

    /// The next value, or `None` past the last one.
    pub fn next_value(&mut self) -> Option<&'a V> {
        if let Some(head) = self.head.take() {
            return Some(head);
        }
        if self.rest.is_none() {
            self.probe();
        }
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        match self.rest {
            Some(chain) => Some(&chain[self.left]),
            None => None,
        }
    }

    /// Probes the overflow map for the key's overflow values.
    fn probe(&mut self) {
        let chain = self.overflow.chain(&self.key);
        self.left = chain.len();
        self.rest = Some(chain);
    }
}
