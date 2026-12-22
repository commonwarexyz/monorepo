use commonware_allocator::mimalloc;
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

// Combines containers that hold runs with each other kind of container.
fn bench_runs(
    group: &mut BenchmarkGroup<'_, WallTime>,
    op: impl Fn(&Bitmap, &Bitmap, u64) -> Bitmap,
) {
    let (mut runs, mut overlapping, mut values) = (Bitmap::new(), Bitmap::new(), Bitmap::new());
    for start in (0..65536).step_by(256) {
        runs.insert_range(start..start + 160);
        overlapping.insert_range(start + 64..start + 224);
        for value in (start..start + 256).step_by(32) {
            values.insert(value);
        }
    }
    let bitmap: Bitmap = (0..65536).step_by(2).collect();
    for (name, other) in [
        ("runs", &overlapping),
        ("values", &values),
        ("bitmap", &bitmap),
    ] {
        group.bench_function(format!("runs=256 other={name} impl=ours"), |b| {
            b.iter(|| op(black_box(&runs), black_box(other), u64::MAX));
        });
    }

    // Use a result with 2250 runs, which is smaller as a bitmap.
    let pairs: Bitmap = (0..9000).filter(|value| value % 4 < 2).collect();
    let one: Bitmap = [1].into_iter().collect();
    group.bench_function("runs=2250 other=bitmap chained=true impl=ours", |b| {
        b.iter(|| {
            let result = black_box(&pairs).difference(black_box(&one), u64::MAX);
            op(black_box(&bitmap), &result, u64::MAX)
        });
    });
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
