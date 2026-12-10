// A HashMap at an associated type: Key: Hash is the bound of the trait item, which no caller of
// use_map is checked against, and Bad hashes with a panic.
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
#[derive(PartialEq, Eq)]
pub struct Bad(pub u32);
impl Hash for Bad {
    fn hash<H: Hasher>(&self, _s: &mut H) {
        panic!("custom hash");
    }
}
pub trait Assoc {
    type Key: Eq + Hash;
}
pub struct Tag;
impl Assoc for Tag {
    type Key = Bad;
}
fn use_map<T: Assoc>(k: T::Key) -> Option<u32> {
    let mut m: HashMap<T::Key, u32> = HashMap::new();
    m.insert(k, 1)
}
pub fn f() -> Option<u32> {
    use_map::<Tag>(Bad(7))
}
