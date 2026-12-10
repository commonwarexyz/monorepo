// A BTreeMap whose key type derives Ord: the model compares keys with Lean's Ord, and a
// local data type has none that the translation states.
use std::collections::BTreeMap;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct K(pub u8, pub u8);

pub fn f(m: &mut BTreeMap<K, u8>) -> Option<u8> {
    m.insert(K(1, 2), 3)
}
