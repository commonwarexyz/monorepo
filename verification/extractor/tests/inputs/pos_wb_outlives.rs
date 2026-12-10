// The reference that the map lends is moved to a second variable, and the first one goes
// out of scope. A write through the second one still has to go back into the map.
use std::collections::BTreeMap;

pub fn f(m: &mut BTreeMap<u64, u64>, k: u64) {
    let slot = match m.get_mut(&k) {
        Some(s) => s,
        None => return,
    };
    *slot += 1;
}
