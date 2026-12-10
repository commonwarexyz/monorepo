// A generic function whose key bound a caller meets with a type whose Ord is its own: the
// generated definition compares keys with the Lean Ord of its binder.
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

fn put<Q: Ord>(m: &mut BTreeMap<Q, u8>, q: Q) -> Option<u8> {
    m.insert(q, 1)
}

pub fn f(m: &mut BTreeMap<K, u8>) -> Option<u8> {
    put(m, K(1))
}
