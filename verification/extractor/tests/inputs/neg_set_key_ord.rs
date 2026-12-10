// A BTreeSet whose element type has an Ord of its own: reversed. The model orders the set
// with Lean's Ord.
use std::cmp::Ordering;
use std::collections::BTreeSet;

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

pub fn f(s: &mut BTreeSet<K>) -> bool {
    s.insert(K(1))
}
