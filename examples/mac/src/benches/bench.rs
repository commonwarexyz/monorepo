use commonware_allocator::mimalloc;
use criterion::criterion_main;

mod common;
mod follower;
mod pool;
mod propose;
mod seal;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

criterion_main!(
    propose::benches,
    seal::benches,
    follower::benches,
    pool::benches,
);
