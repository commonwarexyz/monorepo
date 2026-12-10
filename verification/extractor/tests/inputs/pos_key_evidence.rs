// A bound on Ord also asks for the Lean order that the map model compares keys with.
use std::collections::BTreeMap;

pub fn f<K: Ord>(map: &mut BTreeMap<K, u64>, key: K) -> Option<u64> {
    map.insert(key, 1)
}
