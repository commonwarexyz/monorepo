// A function returns a mutable reference inside an Option, after it changed another part
// of the value the reference points into. It returns the referent, a write-back function
// and the parameter as it is at the return. The caller writes through the reference.
use std::collections::BTreeMap;

pub struct Store {
    map: BTreeMap<u64, u64>,
    hits: u64,
}

fn slot(store: &mut Store, key: u64) -> Option<&mut u64> {
    let value = store.map.get_mut(&key)?;
    store.hits += 1;
    Some(value)
}

pub fn f(store: &mut Store, key: u64) -> u64 {
    match slot(store, key) {
        Some(value) => {
            *value += 1;
            *value
        }
        None => 0,
    }
}
