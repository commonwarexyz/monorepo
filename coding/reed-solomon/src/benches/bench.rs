//! Compare raw transforms and authenticated coding with the same allocator.
//! Raw cases report bytes per shard. Scheme cases report bytes per payload.

use commonware_allocator::mimalloc;
use commonware_bench::Inputs;
use commonware_utils::test_rng;
use criterion::criterion_main;
use rand::Rng;

mod encode;
mod recover;
mod scheme;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

/// Use one third of the shards, rounded up, as the recovery threshold.
/// Every case has enough parity to recover without originals.
fn cases() -> impl Iterator<Item = (usize, usize)> {
    let totals: &[usize] = match Inputs::current() {
        Inputs::Smoke => &[10],
        Inputs::Standard => &[10, 25, 50, 100, 250],
        Inputs::Full => &[10, 25, 50, 100, 150, 200, 250, 255, 256],
    };
    totals.iter().map(|&n| {
        let k = n.div_ceil(3);
        (k, n - k)
    })
}

/// Use whole 64-byte chunks to isolate the transform from partial chunk handling.
fn sizes() -> &'static [usize] {
    match Inputs::current() {
        Inputs::Smoke => &[64],
        Inputs::Standard => &[1024, 16384],
        Inputs::Full => &[64, 1024, 4096, 16384, 65536],
    }
}

fn input(len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    test_rng().fill_bytes(&mut data);
    data
}

criterion_main!(encode::benches, recover::benches, scheme::benches);
