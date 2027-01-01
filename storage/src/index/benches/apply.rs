//! Standalone, opt-in measurement of applying sorted update batches to a large partitioned index.
//!
//! Builds a P=3 `FourCap` ordered index of `items` 32-byte keys, then applies random batches of
//! distinct keys in key order: about 90% replace a key's value, 10% remove the key, and keys removed
//! earlier are added back. Every mode applies its own batches to the same index, round-robin, so the
//! index grows and shrinks the same way under each. The modes are:
//!
//! - `cursor`: each update is applied through a cursor, one key at a time, as QMDB applies a diff
//!   to an index that does not apply sorted batches
//! - `sorted@seq`: [`Unordered::apply_sorted`] on [`Sequential`]
//! - `sorted@<n>`: [`Unordered::apply_sorted`] on a Rayon pool of `n` threads that always splits a
//!   batch into `n` parts, with no adaptive policy choosing between serial and parallel runs
//!
//! Usage: `cargo bench -p commonware-storage --bench index_apply -- <items> [batch=<n>]...
//! [threads=<n>]... [rounds=<n>]`. With no arguments it does nothing.

use common::DummyMetrics;
use commonware_allocator::mimalloc;
use commonware_parallel::{Rayon, Sequential, Strategy, mocks::Explorer, rayon::ThreadPoolBuilder};
use commonware_storage::{
    index::{Cursor as _, SortedUpdate, Unordered, partitioned},
    translator::FourCap,
};
use commonware_utils::{GOLDEN_RATIO, NZUsize, TestRng, rng::mix64};
use rand::{RngExt as _, seq::index};
use std::time::{Duration, Instant};

mod common;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

/// The 32-byte key numbered `id`, spread uniformly over the key space.
fn key(id: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (word, i) in out.as_chunks_mut::<8>().0.iter_mut().zip(1u64..) {
        *word = mix64(id.wrapping_add(i).wrapping_mul(GOLDEN_RATIO)).to_be_bytes();
    }
    out
}

/// The live value of every key id, or `None` once removed.
struct Model {
    values: Vec<Option<u64>>,
    next: u64,
    rng: TestRng,
}

impl Model {
    /// A batch of `size` distinct keys in key order, with the model advanced past it.
    fn batch(&mut self, size: usize) -> Vec<([u8; 32], Option<u64>, Option<u64>)> {
        let mut batch: Vec<_> = index::sample(&mut self.rng, self.values.len(), size)
            .into_iter()
            .map(|id| {
                let old = self.values[id];
                let new = if old.is_none() || self.rng.random_bool(0.9) {
                    self.next += 1;
                    Some(self.next)
                } else {
                    None
                };
                self.values[id] = new;
                (key(id as u64), old, new)
            })
            .collect();
        batch.sort_unstable_by_key(|entry| entry.0);
        batch
    }
}

/// Apply `updates` one key at a time through cursors.
fn apply_cursor<I: Unordered<Value = u64>>(index: &mut I, updates: &[SortedUpdate<'_, u64>]) {
    for update in updates {
        match (update.old, update.new) {
            (Some(old), new) => {
                let mut cursor = index.get_mut(update.key).expect("key should exist");
                assert!(cursor.find(|value| *value == old), "old value should exist");
                match new {
                    Some(new) => cursor.update(new),
                    None => cursor.delete(),
                }
            }
            (None, Some(new)) => index.insert(update.key, new),
            (None, None) => {}
        }
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.iter().any(|a| a == "--list") {
        return;
    }
    let numbers = |prefix: &str| -> Vec<usize> {
        argv.iter()
            .filter_map(|a| a.strip_prefix(prefix))
            .map(|v| v.parse().expect("expected a positive integer"))
            .collect()
    };
    let Some(items) = argv.iter().find_map(|a| a.parse::<u64>().ok()) else {
        eprintln!("index_apply is opt-in; pass a key count (e.g. `-- 100000000`)");
        return;
    };
    let mut batches = numbers("batch=");
    if batches.is_empty() {
        batches = vec![1_000, 10_000, 100_000];
    }
    let mut threads = numbers("threads=");
    if threads.is_empty() {
        threads = vec![2, 4, 8];
    }
    let rounds = numbers("rounds=").first().copied().unwrap_or(20);
    assert!(
        items > 0 && rounds > 0 && threads.iter().all(|&n| n > 0),
        "items, rounds, and threads must be positive"
    );
    assert!(
        batches.iter().all(|&size| size > 0 && size as u64 <= items),
        "each batch must hold between 1 and {items} keys"
    );

    let mut index = partitioned::ordered::Index::<_, u64, 3>::new(DummyMetrics, FourCap);
    let start = Instant::now();
    for id in 0..items {
        index.insert(&key(id), id);
    }
    println!(
        "index_apply: items={items} build={:.1}s",
        start.elapsed().as_secs_f64()
    );
    let mut model = Model {
        values: (0..items).map(Some).collect(),
        next: items,
        rng: TestRng::new(0),
    };
    let pools: Vec<(usize, Explorer)> = threads
        .iter()
        .map(|&n| {
            let pool = Rayon::new(ThreadPoolBuilder::new(NZUsize!(n))).unwrap();
            (n, Explorer::parallel(&pool))
        })
        .collect();

    for &size in &batches {
        let modes = 2 + pools.len();
        let mut spent = vec![Duration::ZERO; modes];
        for _ in 0..rounds {
            for (mode, total) in spent.iter_mut().enumerate() {
                let batch = model.batch(size);
                let updates: Vec<SortedUpdate<'_, u64>> = batch
                    .iter()
                    .map(|(key, old, new)| SortedUpdate {
                        key,
                        old: *old,
                        new: *new,
                    })
                    .collect();
                let start = Instant::now();
                match mode {
                    0 => apply_cursor(&mut index, &updates),
                    1 => index.apply_sorted(&updates, &Sequential),
                    _ => apply_on(&mut index, &pools[mode - 2].1, &updates),
                }
                *total += start.elapsed();
            }
        }
        let per = |d: Duration| d.as_nanos() as f64 / (rounds * size) as f64;
        let mut line = format!(
            "  batch={size} cursor={:.1} sorted@seq={:.1}",
            per(spent[0]),
            per(spent[1])
        );
        for (i, (n, _)) in pools.iter().enumerate() {
            line += &format!(" sorted@{n}={:.1}", per(spent[2 + i]));
        }
        println!("{line} ns/update");
    }
}

/// Apply `updates` on `strategy`, from inside one of its threads as QMDB's index job does.
fn apply_on<I: Unordered<Value = u64>, S: Strategy>(
    index: &mut I,
    strategy: &S,
    updates: &[SortedUpdate<'_, u64>],
) {
    strategy.join(|| index.apply_sorted(updates, strategy), || ());
}
