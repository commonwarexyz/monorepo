// A BTreeMap whose key type has an Ord of its own: reversed.
use std::cmp::Ordering;
use std::collections::BTreeMap;

#[derive(PartialEq, Eq)]
pub struct K(pub u8);

impl PartialOrd for K {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl Ord for K {
    fn cmp(&self, o: &Self) -> Ordering {
        o.0.cmp(&self.0)
    }
}

pub fn f(m: &mut BTreeMap<K, u8>) -> Option<u8> {
    m.insert(K(1), 2)
}
