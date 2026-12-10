// A HashMap whose key type has a PartialEq of its own: every two keys are equal.
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

pub struct K(pub u8);

impl PartialEq for K {
    fn eq(&self, _o: &Self) -> bool {
        true
    }
}

impl Eq for K {}

impl Hash for K {
    fn hash<H: Hasher>(&self, _h: &mut H) {}
}

pub fn f(m: &mut HashMap<K, u8>) -> Option<u8> {
    m.insert(K(1), 2)
}
