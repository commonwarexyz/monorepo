use commonware_bench::Inputs;
use commonware_utils::{TestRng, cache::Cache};
use criterion::{Criterion, criterion_group};
use rand::RngExt as _;
use std::{hint::black_box, num::NonZeroUsize};

/// Lookups per measured pass.
const LOOKUPS: usize = 4096;

/// Passes generated per capacity. A measurement cycles through them so consecutive passes look up
/// different keys.
const PASSES: usize = 256;

fn capacities() -> &'static [usize] {
    match Inputs::current() {
        Inputs::Smoke => &[1 << 10],
        Inputs::Standard | Inputs::Full => &[1 << 14, 1 << 18, 1 << 22],
    }
}

/// Benchmarks resolving residents of a full cache through an external slot index
/// (`via=slot`: one array load, then [Cache::get_at]) against the cache's own lookup
/// (`via=hash`: [Cache::get]). Both read the same sorted batches of keys.
fn bench_get_at(c: &mut Criterion) {
    for &capacity in capacities() {
        // Fill the cache, recording each key's slot.
        let mut cache = Cache::new(NonZeroUsize::new(capacity).unwrap());
        let mut slots = vec![0u32; capacity];
        for key in 0..capacity as u64 {
            let (slot, value) = cache.get_or_insert_mut((0u64, key), || 0u64);
            *value = key;
            slots[key as usize] = slot as u32;
        }
        for key in 0..capacity as u64 {
            let slot = slots[key as usize] as usize;
            assert_eq!(cache.get_at(slot, &(0, key)), Some(&key));
        }

        let mut rng = TestRng::new(capacity as u64);
        let mut keys = Vec::with_capacity(PASSES * LOOKUPS);
        for _ in 0..PASSES {
            let mut pass: Vec<u64> = (0..LOOKUPS)
                .map(|_| rng.random_range(0..capacity as u64))
                .collect();
            pass.sort_unstable();
            keys.extend(pass);
        }

        let mut next = 0;
        c.bench_function(
            &format!("{}/capacity={capacity} via=slot", module_path!()),
            |b| {
                b.iter(|| {
                    for &key in &keys[next * LOOKUPS..(next + 1) * LOOKUPS] {
                        let slot = slots[key as usize] as usize;
                        black_box(cache.get_at(slot, black_box(&(0, key))));
                    }
                    next = (next + 1) % PASSES;
                });
            },
        );

        let mut next = 0;
        c.bench_function(
            &format!("{}/capacity={capacity} via=hash", module_path!()),
            |b| {
                b.iter(|| {
                    for &key in &keys[next * LOOKUPS..(next + 1) * LOOKUPS] {
                        black_box(cache.get(black_box(&(0, key))));
                    }
                    next = (next + 1) % PASSES;
                });
            },
        );
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_get_at,
}
