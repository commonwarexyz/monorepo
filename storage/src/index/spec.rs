//! What the chain of a translated key guarantees, stated in Rust and proved in Lean.
//!
//! Every key whose translated key is the same shares one chain: production's [`Cursor`] and
//! [`Values`] (`chain.rs`) walk and change it. This module runs them on one chain, held by the
//! model maps [`Slot`] and [`Chains`] in place of the index's hash or tree map, and [`claims`]
//! states what holds. `verification/qmdb` compiles this module and `chain.rs` unchanged, extracts
//! them to Lean with Aeneas and proves that every function of [`claims`] returns `true` on every
//! input.
//!
//! A location's key is `keys[location]`, so the claims hold for every way an adversary makes keys
//! collide: they range over every chain of locations and every assignment of keys to them.
//! Production finds a key by reading the operation at each location; [`get`] and [`update`]
//! restate those loops (`any::Db::get_with_loc` and `index_build::update_at_cursor`) with the key
//! read from `keys`. The code uses explicit loops and matches, which Aeneas translates without
//! hand-written models.

// Explicit matches and loops keep the code in the subset Aeneas translates.
#![allow(
    clippy::option_if_let_else,
    clippy::manual_map,
    clippy::single_match,
    clippy::len_zero
)]

#[path = "spec/claims.rs"]
pub(crate) mod claims;

use super::chain::{Cursor, IndexEntry, OverflowMap, Tally, Values};
use alloc::vec::Vec;

/// An index entry that owns its inline value, for one translated key.
pub(crate) struct Slot {
    value: u64,
}

impl IndexEntry<u64> for Slot {
    type Key = ();

    fn key(&self) {}

    fn get(&self) -> &u64 {
        &self.value
    }

    fn get_mut(&mut self) -> &mut u64 {
        &mut self.value
    }

    fn remove(self) {}
}

/// The overflow values of one translated key, oldest first, or `None` if it has none.
pub(crate) struct Chains {
    chain: Option<Vec<u64>>,
}

impl OverflowMap<(), u64> for Chains {
    fn is_empty(&self) -> bool {
        self.chain.is_none()
    }

    fn take(&mut self, _: &()) -> Vec<u64> {
        match self.chain.take() {
            Some(chain) => chain,
            None => Vec::new(),
        }
    }

    fn put(&mut self, _: (), chain: Vec<u64>) {
        self.chain = Some(chain);
    }

    fn chain(&self, _: &()) -> &[u64] {
        match &self.chain {
            Some(chain) => chain,
            None => &[],
        }
    }
}

/// Metrics that count nothing.
pub(crate) struct Uncounted;

impl Tally for Uncounted {
    fn item_added(&self) {}

    fn item_removed(&self) {}

    fn key_removed(&self) {}
}

/// The overflow map holding `chain` as the key's overflow values, as the index stores them: none
/// when it is empty.
pub(crate) fn chains(chain: Vec<u64>) -> Chains {
    if chain.len() == 0 {
        Chains { chain: None }
    } else {
        Chains { chain: Some(chain) }
    }
}

/// The chain as a list: the inline value `head`, then the overflow values `chain` newest first.
pub(crate) fn order(head: u64, chain: &[u64]) -> Vec<u64> {
    let mut out = Vec::new();
    out.push(head);
    let mut i = chain.len();
    while i > 0 {
        i -= 1;
        out.push(chain[i]);
    }
    out
}

/// The value a cursor or iterator step returned.
pub(crate) const fn copied(value: Option<&u64>) -> Option<u64> {
    match value {
        Some(value) => Some(*value),
        None => None,
    }
}

/// The values a [`Cursor`] visits on the chain of `head` and `chain`, from its first `next()`
/// until it returns `None`, followed by the inline value the cursor writes back.
pub(crate) fn visit(head: u64, chain: Vec<u64>) -> Vec<u64> {
    let mut overflow = chains(chain);
    let mut seen = Vec::new();
    {
        let mut cursor = Cursor::new(Slot { value: head }, &mut overflow, Uncounted);
        let mut walking = true;
        while walking {
            match cursor.next() {
                Some(value) => seen.push(*value),
                None => walking = false,
            }
        }
        cursor.finish();
        match cursor.take_entry() {
            Some(entry) => seen.push(entry.value),
            None => {}
        }
    }
    seen
}

/// The values [`Values`] yields for a key whose inline value is `head`, until it returns `None`.
pub(crate) fn values(head: Option<&u64>, overflow: &Chains) -> Vec<u64> {
    let mut seen = Vec::new();
    let mut values = Values::new(head, overflow, ());
    let mut walking = true;
    while walking {
        match values.next_value() {
            Some(value) => seen.push(*value),
            None => walking = false,
        }
    }
    seen
}

/// Production's `get`: the first location [`Values`] yields whose key is `key`.
pub(crate) fn get(head: Option<&u64>, overflow: &Chains, keys: &[u64], key: u64) -> Option<u64> {
    let mut values = Values::new(head, overflow, ());
    let mut found = None;
    let mut walking = true;
    while walking {
        match copied(values.next_value()) {
            Some(location) => {
                if keys[location as usize] == key {
                    found = Some(location);
                    walking = false;
                }
            }
            None => walking = false,
        }
    }
    found
}

/// Production's update of `key` to the location `new`: a [`Cursor`] steps through the chain until
/// it finds a location whose key is `key`, replaces it with `new`, or inserts `new` if there is
/// none, and writes the chain back. Returns the inline value and overflow values it leaves.
pub(crate) fn update(
    head: u64,
    chain: Vec<u64>,
    keys: &[u64],
    key: u64,
    new: u64,
) -> (Option<u64>, Chains) {
    let mut overflow = chains(chain);
    let mut written = None;
    {
        let mut cursor = Cursor::new(Slot { value: head }, &mut overflow, Uncounted);
        let mut found = false;
        let mut walking = true;
        while walking {
            let location = match cursor.next() {
                Some(location) => *location,
                None => {
                    walking = false;
                    0
                }
            };
            if walking && keys[location as usize] == key {
                found = true;
                walking = false;
            }
        }
        if found {
            cursor.update(new);
        } else {
            cursor.insert(new);
        }
        cursor.finish();
        match cursor.take_entry() {
            Some(entry) => written = Some(entry.value),
            None => {}
        }
    }
    (written, overflow)
}

/// The first location of `list` whose key is `key`.
pub(crate) fn first_with(list: &[u64], keys: &[u64], key: u64) -> Option<u64> {
    let mut i = 0;
    while i < list.len() {
        if keys[list[i] as usize] == key {
            return Some(list[i]);
        }
        i += 1;
    }
    None
}

/// Whether every location of `list` has a key in `keys`.
pub(crate) fn keyed(list: &[u64], keys: &[u64]) -> bool {
    let mut i = 0;
    while i < list.len() {
        if list[i] >= keys.len() as u64 {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether the locations of `list` have pairwise different keys, as the locations in an index's
/// chain do: the index holds one location per active key.
pub(crate) fn distinct(list: &[u64], keys: &[u64]) -> bool {
    let mut i = 0;
    while i < list.len() {
        if !unique_from(list, keys, i) {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether no location of `list` after index `i` has the key of `list[i]`.
pub(crate) fn unique_from(list: &[u64], keys: &[u64], i: usize) -> bool {
    let mut j = i + 1;
    while j < list.len() {
        if keys[list[i] as usize] == keys[list[j] as usize] {
            return false;
        }
        j += 1;
    }
    true
}

/// Whether two lists of values are equal.
pub(crate) fn same_values(a: &[u64], b: &[u64]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Whether a chain of `chain.len()` overflow values, with its inline value and one more value, could
/// not be held in a vector. Such a chain cannot exist in memory; excluding it keeps the claims'
/// lists representable.
pub(crate) const fn too_long(chain: &[u64]) -> bool {
    chain.len() > usize::MAX - 2
}

/// Whether two optional locations are equal.
pub(crate) const fn same_location(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::claims;
    use alloc::vec::Vec;

    /// The claims that Lean proves hold on every chain of up to five locations among six, with every
    /// assignment of keys from three, which includes every pattern of collisions.
    #[test]
    fn claims_hold_on_small_chains() {
        let mut keys = [0u64; 6];
        for assignment in 0..3u64.pow(6) {
            let mut rest = assignment;
            for key in &mut keys {
                *key = rest % 3;
                rest /= 3;
            }
            for len in 0..5usize {
                for start in 0..6u64 {
                    let chain: Vec<u64> = (0..len as u64).map(|i| (start + i + 1) % 6).collect();
                    assert!(claims::chain_visits(start, chain.clone()));
                    for key in 0..3 {
                        assert!(claims::translated_get(start, chain.clone(), &keys, key));
                        for new in 0..6 {
                            assert!(claims::held_after(start, chain.clone(), &keys, key, new));
                        }
                    }
                }
            }
        }
    }
}
