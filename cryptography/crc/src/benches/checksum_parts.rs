use commonware_cryptography_crc::checksum_parts;
use criterion::{Criterion, criterion_group};
use std::hint::black_box;

fn bench_checksum_parts(c: &mut Criterion) {
    // The freezer passes epoch, section, position, and added as four slices.
    let entry = [0x5a; 25];
    let parts = [&entry[..8], &entry[8..16], &entry[16..24], &entry[24..]];
    c.bench_function(&format!("{}/shape=freezer_entry", module_path!()), |b| {
        b.iter(|| checksum_parts(black_box(&parts)));
    });
}

criterion_group!(benches, bench_checksum_parts);
