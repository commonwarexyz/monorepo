use commonware_allocator::mimalloc;
use criterion::criterion_main;

mod get;
mod put;
mod put_start_sync;
mod read_back;
mod read_index;
mod restart;
mod start_sync;
mod utils;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

criterion_main!(
    put::benches,
    get::benches,
    restart::benches,
    start_sync::benches,
    read_index::benches,
    read_back::benches,
    put_start_sync::benches
);
