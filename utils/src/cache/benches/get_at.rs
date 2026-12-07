use commonware_bench::Inputs;
use commonware_utils::{TestRng, cache::Cache};
use criterion::{Criterion, criterion_group};
use rand::{RngExt as _, seq::SliceRandom as _};
use std::{cell::OnceCell, hint::black_box, num::NonZeroUsize};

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

/// A full cache, the slot of each of its keys, and the keys to look up.
struct Fixture {
    /// Holds a value under every key `(0, key)` with `key` below the capacity.
    cache: Cache<(u64, u64), u64>,

    /// The slot that holds `key`, at index `key`.
    slots: Vec<u32>,

    /// [PASSES] sorted batches of [LOOKUPS] keys.
    keys: Vec<u64>,
}

impl Fixture {
    fn new(capacity: usize) -> Self {
        let mut rng = TestRng::new(capacity as u64);

        // Fill the cache in a random key order so that neighboring keys do not sit in neighboring
        // slots, recording each key's slot.
        let mut order: Vec<u64> = (0..capacity as u64).collect();
        order.shuffle(&mut rng);
        let mut cache = Cache::new(NonZeroUsize::new(capacity).unwrap());
        let mut slots = vec![0u32; capacity];
        for key in order {
            let (slot, value) = cache.get_or_insert_mut((0u64, key), || 0u64);
            *value = key;
            slots[key as usize] = slot as u32;
        }
        for key in 0..capacity as u64 {
            let slot = slots[key as usize] as usize;
            assert_eq!(cache.get_at(slot, &(0, key)), Some(&key));
        }

        let mut keys: Vec<u64> = (0..PASSES * LOOKUPS)
            .map(|_| rng.random_range(0..capacity as u64))
            .collect();
        for pass in keys.as_chunks_mut::<LOOKUPS>().0 {
            pass.sort_unstable();
        }

        Self { cache, slots, keys }
    }
}

/// Benchmarks resolving residents of a full cache through an external slot index
/// (`via=slot`: one array load, then [Cache::get_at]) against the cache's own lookup
/// (`via=hash`: [Cache::get]). Both read the same sorted batches of keys.
fn bench_get_at(c: &mut Criterion) {
    for &capacity in capacities() {
        // Build the fixture once, and only when one of its benchmarks is selected.
        let fixture = OnceCell::new();

        let mut next = 0;
        c.bench_function(
            &format!("{}/capacity={capacity} via=slot", module_path!()),
            |b| {
                let Fixture { cache, slots, keys } = fixture.get_or_init(|| Fixture::new(capacity));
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
                let Fixture { cache, keys, .. } = fixture.get_or_init(|| Fixture::new(capacity));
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
