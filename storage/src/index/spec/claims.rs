//! The claims about the chain of a translated key. Every function here returns `true` on every
//! input; Lean proves it for each function of this module, and fails if one is missing.

use super::{
    chains, distinct, first_with, get, keyed, order, same_location, same_values, too_long, update,
    values, visit,
};
use alloc::vec::Vec;

/// **Every value is visited.** On a chain whose inline value is `head` and whose overflow values
/// are `chain`, a [`Cursor`](super::Cursor) visits every value once, the inline value first and
/// then the overflow values newest first, and writes the inline value back unchanged; [`Values`]
/// (super::Values), which `get` iterates, yields the same values in the same order.
pub(crate) fn chain_visits(head: u64, chain: Vec<u64>) -> bool {
    if too_long(&chain) {
        return true;
    }
    let expected = order(head, &chain);
    let walked = visit(head, chain.clone());
    let mut back = expected.clone();
    back.push(head);
    same_values(&walked, &back) && same_values(&values(Some(&head), &chains(chain)), &expected)
}

/// **Translated-key collisions.** Whatever keys share the chain, `get` returns the first location
/// in the chain whose key is `key`: every colliding location is read, and none is skipped.
pub(crate) fn translated_get(head: u64, chain: Vec<u64>, keys: &[u64], key: u64) -> bool {
    if too_long(&chain) {
        return true;
    }
    let list = order(head, &chain);
    if !keyed(&list, keys) {
        return true;
    }
    same_location(
        get(Some(&head), &chains(chain), keys, key),
        first_with(&list, keys, key),
    )
}

/// **An update is held.** In a chain whose locations have different keys, updating `key` to the
/// location `new` of an update of `key` leaves a chain in which `get` finds `key` at `new`.
pub(crate) fn held_after(head: u64, chain: Vec<u64>, keys: &[u64], key: u64, new: u64) -> bool {
    if too_long(&chain) {
        return true;
    }
    let list = order(head, &chain);
    if !keyed(&list, keys) || new >= keys.len() as u64 || keys[new as usize] != key {
        return true;
    }
    if !distinct(&list, keys) {
        return true;
    }
    let (written, overflow) = update(head, chain, keys, key, new);
    match written {
        Some(head) => same_location(get(Some(&head), &overflow, keys, key), Some(new)),
        None => false,
    }
}
