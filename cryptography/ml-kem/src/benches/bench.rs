use commonware_allocator::mimalloc;
use criterion::criterion_main;

mod decapsulation;
mod encapsulation;
mod key_generation;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

criterion_main!(
    key_generation::benches,
    encapsulation::benches,
    decapsulation::benches
);
