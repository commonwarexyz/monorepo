// A hash map's drain keeps a mutable borrow of the map. No hand model says what it leaves in the
// map, so the map could not be read back from it.
use std::collections::HashMap;

pub fn f(m: &mut HashMap<u64, u64>) -> u64 {
    let _d = m.drain();
    0
}
