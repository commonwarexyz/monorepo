// A std hash map entry moved into an Option keeps its borrow inside a type that has no hand
// model of what it leaves in the map, so the map could not be read back from it.
use std::collections::hash_map::{Entry, HashMap};

pub fn f(m: &mut HashMap<u64, u64>, k: u64) {
    let e = match m.entry(k) {
        Entry::Occupied(o) => Some(o),
        Entry::Vacant(_) => None,
    };
    if let Some(mut o) = e {
        o.insert(1);
    }
}
