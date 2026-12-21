//! Benchmarks reads that [commonware_glue::stateful] batches make through their database handle.

use commonware_allocator::mimalloc;
use criterion::criterion_main;

mod read;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

criterion_main!(read::benches);
