//! Benchmark entry point for all QMDB benchmarks.

use commonware_allocator::mimalloc;
use criterion::criterion_main;

mod apply_batch;
mod chained_growth;
mod common;
mod generate;
mod immutable_key_value_proof;
mod immutable_merkleize;
mod init;
mod merkleize;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

criterion_main!(
    apply_batch::benches,
    chained_growth::benches,
    generate::benches,
    immutable_key_value_proof::benches,
    immutable_merkleize::benches,
    init::benches,
    merkleize::benches
);
