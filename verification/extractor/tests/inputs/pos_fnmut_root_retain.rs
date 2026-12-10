// A root captures its callable with state by &mut in a closure that BTreeMap::retain calls once
// per entry, as Metadata::retain does. The closure keeps the callable as its state.
use std::collections::BTreeMap;

pub fn f(m: &mut BTreeMap<u64, u64>, mut keep: impl FnMut(&u64, &u64) -> bool) {
    m.retain(|k, v| keep(k, v));
}
