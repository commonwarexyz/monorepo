use commonware_allocator::mimalloc;
use commonware_cryptography::{Hasher, Sha256};
use criterion::criterion_main;

mod common;
mod grinding;
mod hashmap_insert;
mod hashmap_insert_fixed;
mod hashmap_iteration;
mod insert;
mod insert_and_retain;
mod lookup;
mod lookup_miss;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

pub(crate) type Digest = <Sha256 as Hasher>::Digest;

pub(crate) use common::DummyMetrics;

criterion_main!(
    grinding::benches,
    hashmap_iteration::benches,
    hashmap_insert_fixed::benches,
    hashmap_insert::benches,
    insert::benches,
    insert_and_retain::benches,
    lookup::benches,
    lookup_miss::benches,
);
