// A HashMap with a hasher of its own: the model finds keys by equality and never hashes, so
// the hasher's code would not run.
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
        Count(0)
    }
}

pub fn f(m: &mut HashMap<u64, u8, Build>) -> Option<u8> {
    m.insert(1, 2)
}
