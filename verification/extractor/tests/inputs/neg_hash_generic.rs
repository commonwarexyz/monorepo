// A generic insert: its caller's key type hashes with a panic, which the model never runs.
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
#[derive(PartialEq, Eq)]
pub struct Bad(pub u32);
impl Hash for Bad {
    fn hash<H: Hasher>(&self, _s: &mut H) {
        panic!("custom hash");
    }
}
fn put<K: Eq + Hash>(m: &mut HashMap<K, u8>, k: K) -> Option<u8> {
    m.insert(k, 1)
}
pub fn f(m: &mut HashMap<Bad, u8>) -> Option<u8> {
    put(m, Bad(7))
}
