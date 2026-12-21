use commonware_allocator::mimalloc;
use commonware_bench::Inputs;
use commonware_utils::bitmap::roaring::Bitmap;
use criterion::{BenchmarkGroup, criterion_main, measurement::WallTime};
use std::hint::black_box;

mod count_ones;
mod roaring_contains;
mod roaring_difference;
mod roaring_insert;
mod roaring_insert_range;
mod roaring_intersection;
mod roaring_iteration;
mod roaring_union;
mod roaring_write;
mod write;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

// Overlapping ranges with a gap between successive pairs in one 16-bit container.
fn bench_runs(
    group: &mut BenchmarkGroup<'_, WallTime>,
    op: impl Fn(&Bitmap, &Bitmap, u64) -> Bitmap,
) {
    let counts: &[u64] = match Inputs::current() {
        Inputs::Smoke => &[1],
        Inputs::Standard => &[1, 256],
        Inputs::Full => &[1, 16, 256, 512],
    };
    for &runs in counts {
        let width = 65536 / runs;
        let mut a = Bitmap::new();
        let mut b = Bitmap::new();
        for i in 0..runs {
            let start = i * width;
            a.insert_range(start..start + width * 5 / 8);
            b.insert_range(start + width / 4..start + width * 7 / 8);
        }
        for limit in [32, 65536] {
            group.bench_function(format!("runs={runs} limit={limit} impl=ours"), |bencher| {
                bencher.iter(|| op(black_box(&a), black_box(&b), limit));
            });
        }
    }

    // A short range near the end of a much longer list of runs.
    let mut a = Bitmap::new();
    a.insert_range(64000..64064);
    let mut b = Bitmap::new();
    b.insert_range(768..832);
    for i in 0..2000 {
        let start = 1024 + 32 * i;
        b.insert_range(start..start + 12);
    }
    for limit in [1, 65536] {
        group.bench_function(
            format!("runs=1 other_runs=2001 limit={limit} impl=ours"),
            |bencher| bencher.iter(|| op(black_box(&a), black_box(&b), limit)),
        );
    }
}

criterion_main!(
    count_ones::benches,
    write::benches,
    roaring_insert::benches,
    roaring_insert_range::benches,
    roaring_contains::benches,
    roaring_union::benches,
    roaring_intersection::benches,
    roaring_difference::benches,
    roaring_iteration::benches,
    roaring_write::benches,
);
