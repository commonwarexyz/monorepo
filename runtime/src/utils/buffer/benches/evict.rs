//! Benchmark filling the page cache with the pages of a blob after the last handle of another
//! blob whose pages fill the cache is dropped.

use super::create_append;
use commonware_bench::Inputs;
use commonware_runtime::{Runner, Storage, buffer::paged::CacheRef, deterministic};
use commonware_utils::{NZU16, NZUsize, Widen};
use criterion::Criterion;
use std::{
    num::NonZeroU16,
    time::{Duration, Instant},
};

/// Removing a page costs the same at any page size, so small pages make filling the cache cheap.
const PAGE_SIZE: NonZeroU16 = NZU16!(64);

/// The slots of a 6 GiB cache of 4 KiB pages.
const LARGE: usize = 6 << 18;

/// The cache capacities (in pages) to measure.
fn capacities() -> &'static [usize] {
    match Inputs::current() {
        Inputs::Smoke => &[1 << 12],
        Inputs::Standard => &[1 << 12, 1 << 16],
        Inputs::Full => &[1 << 12, 1 << 16, LARGE],
    }
}

pub fn bench(c: &mut Criterion) {
    let page_size: usize = PAGE_SIZE.widen();
    for &pages in capacities() {
        c.bench_function(
            &format!("{}/op=refill pages={pages}", module_path!()),
            |b| {
                b.iter_custom(|iters| {
                    deterministic::Runner::default().start(|ctx| async move {
                        let cache_ref = CacheRef::new(PAGE_SIZE, NZUsize!(pages));
                        let data = vec![0xABu8; page_size * pages];
                        let mut elapsed = Duration::ZERO;
                        for i in 0..iters {
                            // Fill the cache with one blob's pages and drop its last handle outside
                            // the timed operations.
                            let name = format!("evict_{i}").into_bytes();
                            let mut writer = create_append(&ctx, &name, cache_ref.clone()).await;
                            (writer, _) = writer.append(&data).await.unwrap();
                            writer = writer.sync().await.unwrap();
                            drop(writer);
                            ctx.remove("bench_partition", Some(&name)).await.unwrap();

                            // Every page the next blob caches needs a slot the dropped blob held.
                            let mut writer = create_append(&ctx, &name, cache_ref.clone()).await;
                            let start = Instant::now();
                            (writer, _) = writer.append(&data).await.unwrap();
                            writer = writer.sync().await.unwrap();
                            elapsed += start.elapsed();
                            drop(writer);
                            ctx.remove("bench_partition", Some(&name)).await.unwrap();
                        }
                        elapsed
                    })
                });
            },
        );
    }
}
