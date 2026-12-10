// A mutable iterator whose type has no hand model that says where an item goes back.
use std::collections::HashMap;

pub fn f(m: &mut HashMap<u64, u64>) {
    for v in m.values_mut() {
        *v += 1;
    }
}
