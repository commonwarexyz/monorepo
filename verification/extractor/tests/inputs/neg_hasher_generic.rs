// A generic insert over the hasher: its caller's hasher runs code of its own.
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
pub struct Count(pub u64);
impl Hasher for Count {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        self.0 += bytes.len() as u64;
    }
}
#[derive(Default)]
pub struct Build;
impl BuildHasher for Build {
    type Hasher = Count;
    fn build_hasher(&self) -> Count {
        panic!("hasher built")
    }
}
fn put<S: BuildHasher>(m: &mut HashMap<u64, u8, S>) -> Option<u8> {
    m.insert(1, 2)
}
pub fn f(m: &mut HashMap<u64, u8, Build>) -> Option<u8> {
    put(m)
}
