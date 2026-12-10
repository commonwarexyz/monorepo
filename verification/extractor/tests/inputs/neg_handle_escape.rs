// A map entry keeps a mutable borrow of the map. Wrapping it in another value hides it from
// the extractor, which then could not write the map back.
use std::collections::btree_map::{BTreeMap, Entry};

pub fn f(m: &mut BTreeMap<u64, u64>, k: u64) -> bool {
    let wrapped: Option<Entry<'_, u64, u64>> = Some(m.entry(k));
    wrapped.is_some()
}
