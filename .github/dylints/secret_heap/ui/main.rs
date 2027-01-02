// aux-build:zeroize.rs
// aux-build:bytes.rs
// aux-build:commonware_cryptography.rs

extern crate bytes;
extern crate commonware_cryptography;
extern crate zeroize;

use bytes::{Bytes, BytesMut};
use commonware_cryptography::{Other, Secret};
use std::{
    collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, LinkedList, VecDeque},
    rc::Rc,
    sync::Arc,
};
use zeroize::Zeroizing;

/// The same name in this crate is no guard.
mod other {
    pub struct Secret<T>(T);

    impl<T> Secret<T> {
        pub fn new(value: T) -> Self {
            Self(value)
        }
    }

    pub struct Bytes(pub [u8; 4]);
}

struct Key {
    seed: [u8; 32],
    table: Vec<u64>,
}

struct Nested {
    used: usize,
    key: Key,
}

enum Lazy {
    Empty,
    Ready(Key),
}

struct Wrapper<T>(T);

trait Variant {
    type Table;
}

struct Heap;

impl Variant for Heap {
    type Table = Vec<u8>;
}

struct Inline;

impl Variant for Inline {
    type Table = [u8; 4];
}

struct Of<V: Variant>(V::Table);

/// A type with a destructor that wipes the vector.
struct Nodes(Vec<u64>);

impl zeroize::ZeroizeOnDrop for Nodes {}

fn take<T>(_: T) {}

fn heap(key: Key, nested: Nested) {
    take(Secret::new(vec![0u8; 4])); //~ ERROR
    take(Secret::new(String::new())); //~ ERROR
    take(Secret::new(Box::new([0u8; 4]))); //~ ERROR
    take(Secret::new(Bytes(&[]))); //~ ERROR
    take(Secret::new(BytesMut(std::ptr::null_mut()))); //~ ERROR
    take(Secret::new(key)); //~ ERROR
    take(Secret::new(nested)); //~ ERROR
    take(Secret::new(Lazy::Empty)); //~ ERROR
    take(Secret::new((0u8, vec![0u8]))); //~ ERROR
    take(Secret::new([Vec::<u8>::new(), Vec::new()])); //~ ERROR
    take(Secret::new(None::<Vec<u8>>)); //~ ERROR
    take(Secret::new(Wrapper(vec![0u8]))); //~ ERROR
    take(Secret::new(Of::<Heap>(vec![0]))); //~ ERROR
    take(Some(vec![0u8]).map(Secret::new)); //~ ERROR
    take(Secret::<Vec<u8>>::new(Vec::new())); //~ ERROR
    take(Secret::new(VecDeque::from([0u8]))); //~ ERROR
    take(Secret::new(BinaryHeap::from([0u8]))); //~ ERROR
    take(Secret::new(LinkedList::from([0u8]))); //~ ERROR
    take(Secret::new(HashMap::from([(0u8, 0u8)]))); //~ ERROR
    take(Secret::new(HashSet::from([0u8]))); //~ ERROR
    take(Secret::new(BTreeMap::from([(0u8, 0u8)]))); //~ ERROR
    take(Secret::new(BTreeSet::from([0u8]))); //~ ERROR
}

fn inline<T>(value: T, shared: (Arc<Vec<u8>>, Rc<Vec<u8>>), borrowed: &'static Vec<u8>) {
    take(Secret::new([0u8; 32]));
    take(Secret::new((0u8, [0u64; 4])));
    take(Secret::new(Wrapper([0u8; 32])));
    take(Secret::new(Of::<Inline>([0; 4])));
    take(Secret::new(Zeroizing(vec![0u8; 4])));
    take(Secret::new(Wrapper(Zeroizing(vec![0u8; 4]))));
    take(Secret::new(Nodes(vec![0; 4])));
    take(Secret::new(Secret::new([0u8; 32])));
    take(Secret::new(shared));
    take(Secret::new(borrowed));
    take(Secret::new(other::Bytes([0; 4])));
    take(Secret::new(value));
}

/// Other types, and other functions of a secret.
fn not_a_secret(table: &Secret<Vec<u8>>) {
    take(Other::new(vec![0u8]));
    take(other::Secret::new(vec![0u8]));
    take(Vec::<Vec<u8>>::new());
    take(Secret::expose(table));
}

/// The table is public.
#[cfg_attr(dylint_lib = "secret_heap", allow(secret_heap))]
fn excepted(key: Key) {
    take(Secret::new(key));
}

fn main() {}
