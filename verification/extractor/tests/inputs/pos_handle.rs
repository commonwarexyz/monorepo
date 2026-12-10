// A control for values that keep a mutable borrow without a visible reference: a map entry,
// and an extracting iterator that is mapped and collected.
use std::collections::btree_map::{BTreeMap, Entry};

pub fn f(m: &mut BTreeMap<u64, u64>, k: u64) -> u64 {
    if let Entry::Vacant(e) = m.entry(k) {
        e.insert(7);
    }
    let big: Vec<u64> = m.extract_if(.., |_, v| *v > 5).map(|(k, _)| k).collect();
    big.len() as u64
}
