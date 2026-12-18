//! Time the caller's cost of dropping a keyless MMR snapshot after a prune.
//!
//! ```text
//! writer     append -> capture A and B -> sync -> prune prefix -> keep tip
//! snapshots                                         |
//!   shared                                          +-> time drop A -> drop B
//!   last                                            +-> drop B -> time drop A
//! ```
//!
//! Both snapshots share the same history. A prefix shorter than one blob releases
//! Merkle chunks without unlinking files. Whole blobs also incur the cost of
//! scheduling their closes. The blocking pool finishes those closes separately.

use crate::common::{KeylessDb, keyless_cfg_with, make_fixed_value};
use commonware_bench::Inputs;
use commonware_runtime::{
    Supervisor as _,
    benchmarks::{context, tokio},
    tokio::Context,
};
use commonware_storage::{
    journal::contiguous::Contiguous as _,
    merkle::{Location, mmr::Family as Mmr},
};
use commonware_utils::{NZU64, TestRng};
use criterion::{Criterion, SamplingMode, criterion_group};
use std::{
    num::NonZeroU64,
    time::{Duration, Instant},
};

async fn sample(ctx: &Context, pruned: u64, items_per_blob: NonZeroU64, last: bool) -> Duration {
    // The initial commit and the appends fill the prefix. Keep the batch's commit.
    let cfg = keyless_cfg_with(ctx, items_per_blob);
    let db = KeylessDb::<Mmr>::init(ctx.child("storage"), cfg, None)
        .await
        .unwrap();
    let floor = Location::new(pruned);
    let mut batch = db.new_batch().with_inactivity_floor(floor);
    let mut rng = TestRng::new(42);
    for _ in 1..pruned {
        batch = batch.append(make_fixed_value(&mut rng).as_ref().to_vec());
    }
    let batch = batch.merkleize(&db).await.unwrap();
    let db = db.apply_batch(batch).await.unwrap();

    // Pin the same prefix twice before the writer releases it.
    let (db, snapshot) = db.snapshot().await.unwrap();
    let (db, other) = db.snapshot().await.unwrap();
    let db = db.sync().await.unwrap().prune(floor).await.unwrap();
    assert_eq!(db.bounds().start, floor);
    assert_eq!(snapshot.bounds(), 0..pruned + 1);

    // Drop the other owner on the selected side of the timed interval.
    let survivor = (!last).then_some(other);
    let start = Instant::now();
    drop(snapshot);
    let elapsed = start.elapsed();
    drop(survivor);
    db.destroy().await.unwrap();
    elapsed
}

fn bench_snapshot_drop(c: &mut Criterion) {
    let prefixes: &[u64] = match Inputs::current() {
        Inputs::Smoke => &[8_192],
        Inputs::Standard => &[8_192, 65_536],
        Inputs::Full => &[8_192, 65_536, 1_048_576],
    };
    let runner = tokio::Runner::default();
    let mut group = c.benchmark_group(module_path!());
    group
        .sample_size(10)
        .sampling_mode(SamplingMode::Flat)
        .warm_up_time(Duration::from_millis(1))
        .measurement_time(Duration::from_millis(1));
    for &pruned in prefixes {
        for items_per_blob in [NZU64!(8_192), NZU64!(2_097_152)] {
            for (owner, last) in [("shared", false), ("last", true)] {
                let id = format!("pruned={pruned} items_per_blob={items_per_blob} owner={owner}");
                group.bench_function(id, |b| {
                    b.to_async(&runner).iter_custom(|iters| async move {
                        let ctx = context::get::<Context>();
                        let mut total = Duration::ZERO;
                        for _ in 0..iters {
                            total += sample(&ctx, pruned, items_per_blob, last).await;
                        }
                        total
                    });
                });
            }
        }
    }
    group.finish();
}

criterion_group!(benches, bench_snapshot_drop);
