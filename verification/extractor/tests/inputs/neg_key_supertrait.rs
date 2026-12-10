// The key bound comes from a supertrait of the bound the generic function states.
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
#[derive(PartialEq, Eq)]
pub struct Bad(pub u32);
impl Hash for Bad {
    fn hash<H: Hasher>(&self, _s: &mut H) {
        panic!("custom hash");
    }
}
pub trait Key: Eq + Hash {}
impl Key for Bad {}
fn put<K: Key>(m: &mut HashMap<K, u8>, k: K) -> Option<u8> {
    m.insert(k, 1)
}
pub fn f(m: &mut HashMap<Bad, u8>) -> Option<u8> {
    put(m, Bad(7))
}
