use commonware_allocator::mimalloc;
use criterion::criterion_main;

mod deliver;
mod lookup;
mod lookup_concurrent;
mod serve;
mod utils;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

criterion_main!(
    lookup::benches,
    lookup_concurrent::benches,
    deliver::benches,
    serve::benches,
);
