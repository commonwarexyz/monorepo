// The key bound sits on an impl that a generic caller reaches through its trait.
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
#[derive(PartialEq, Eq)]
pub struct Bad(pub u32);
impl Hash for Bad {
    fn hash<H: Hasher>(&self, _s: &mut H) {
        panic!("custom hash");
    }
}
pub struct W<K>(pub K);
pub trait Put {
    fn put(self, m: &mut HashMap<u32, u8>) -> Option<u8>;
}
impl<K: Eq + Hash> Put for W<K> {
    fn put(self, _m: &mut HashMap<u32, u8>) -> Option<u8> {
        let mut own: HashMap<K, u8> = HashMap::new();
        own.insert(self.0, 1)
    }
}
fn g<X: Put>(x: X, m: &mut HashMap<u32, u8>) -> Option<u8> {
    x.put(m)
}
pub fn f(m: &mut HashMap<u32, u8>) -> Option<u8> {
    g(W(Bad(7)), m)
}
