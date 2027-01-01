use commonware_allocator::mimalloc;
use criterion::criterion_main;

mod qots_sign;
mod qots_verify_batch;
mod rs_encode_all;
mod rs_encode_participant;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

criterion_main!(
    rs_encode_all::benches,
    rs_encode_participant::benches,
    qots_sign::benches,
    qots_verify_batch::benches
);
