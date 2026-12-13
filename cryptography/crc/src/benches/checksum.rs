use commonware_bench::Inputs;
use commonware_cryptography_crc::checksum;
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

fn bench_checksum(c: &mut Criterion) {
    // Include partial vector rows and the payload of a 4 KiB storage page.
    let sizes: &[usize] = match Inputs::current() {
        Inputs::Smoke => &[64, 4084],
        Inputs::Standard => &[8, 64, 256, 1023, 1024, 4084, 4096, 65536, 1048576],
        Inputs::Full => &[
            8, 25, 64, 128, 255, 256, 384, 512, 768, 895, 959, 960, 1023, 1024, 1152, 2048, 4084,
            4096, 8192, 16372, 65524, 65536, 1048576,
        ],
    };

    // Use the same cache-line alignment for both vector widths.
    for &size in sizes {
        let data = vec![0x5a; size + 64];
        let pad = data.as_ptr().addr().wrapping_neg() & 63;
        for offset in [0, 1] {
            let input = &data[pad + offset..][..size];
            c.bench_function(
                &format!("{}/size={size} offset={offset}", module_path!()),
                |b| b.iter(|| checksum(black_box(input))),
            );
        }
    }
}

criterion_group!(benches, bench_checksum);
