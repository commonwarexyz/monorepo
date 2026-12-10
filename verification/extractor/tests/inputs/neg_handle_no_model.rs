// A hash map entry keeps a mutable borrow of the map, like a BTreeMap entry. No hand model
// says what it leaves in the map, so the map could not be read back from it.
use std::collections::hash_map::{Entry, HashMap};

pub fn f(m: &mut HashMap<u64, u64>, k: u64) -> usize {
    if let Entry::Vacant(e) = m.entry(k) {
        e.insert(7);
    }
    m.len()
}
