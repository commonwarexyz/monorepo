//! Benchmark for chained-growth merkleization against Current QMDB variants.
//!
//! Setup (untimed): seed `NUM_KEYS` keys, then grow a chain of `PREBUILT_CHAIN` batches applying
//! each parent while the child is still alive.
//!
//! Timed: do `batches` more merkleize + apply iterations on top of the pre-built chain, with a
//! single random update per batch so each overlay covers a tiny fraction of chunks.
//!
//! The applied-parent benchmark grows a chain in the other order: each parent is applied after its
//! child is created and before the child is merkleized, so the child merkleizes over a parent the
//! database already holds.

use crate::common::{
    Digest, REPLAY_BUFFER_SIZE, WRITE_BUFFER_SIZE, make_fixed_value, seed_db, write_random_updates,
};
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_parallel::Rayon;
use commonware_runtime::{
    BLOB_PAGE_SIZE, Strategizer, Supervisor as _,
    benchmarks::{context, tokio},
    buffer::paged::{CacheRef, page_size},
    tokio::{Config, Context},
};
use commonware_storage::{
    journal::{authenticated::Config as MerkleConfig, contiguous::fixed::Config as FConfig},
    merkle::{self, mmb::Family as Mmb},
    qmdb::{
        any::traits::{DbAny, MerkleizedBatch as _, UnmerkleizedBatch},
        current::{
            Config as CurrentConfig, ordered::fixed::Db as OCFixed, unordered::fixed::Db as UCFixed,
        },
    },
    translator::EightCap,
};
use commonware_utils::{NZU64, NZUsize, TestRng};
use criterion::{Criterion, criterion_group};
use rand::Rng as _;
use std::{
    hint::black_box,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    time::{Duration, Instant},
};

const ITEMS_PER_BLOB: NonZeroU64 = NZU64!(10_000_000);
const THREADS: NonZeroUsize = NZUsize!(8);
const PAGE_SIZE: NonZeroU16 = page_size(BLOB_PAGE_SIZE);
const LARGE_PAGE_CACHE_SIZE: NonZeroUsize = NZUsize!(16_384);
const PARTITION: &str = "bench-chained-growth";

const SMALL_CHUNK_SIZE: usize = 32;
const LARGE_CHUNK_SIZE: usize = 256;

type CurUFix32Mmb =
    UCFixed<Mmb, Context, Digest, Digest, Sha256, EightCap, SMALL_CHUNK_SIZE, Rayon>;
type CurOFix32Mmb =
    OCFixed<Mmb, Context, Digest, Digest, Sha256, EightCap, SMALL_CHUNK_SIZE, Rayon>;
type CurUFix256Mmb =
    UCFixed<Mmb, Context, Digest, Digest, Sha256, EightCap, LARGE_CHUNK_SIZE, Rayon>;
type CurOFix256Mmb =
    OCFixed<Mmb, Context, Digest, Digest, Sha256, EightCap, LARGE_CHUNK_SIZE, Rayon>;

fn merkle_cfg(ctx: &impl Strategizer) -> MerkleConfig<Rayon> {
    MerkleConfig {
        partition: format!("metadata-{PARTITION}"),
        replay_buffer: REPLAY_BUFFER_SIZE,
        strategy: ctx.strategy(THREADS),
        resident_height: Default::default(),
    }
}

fn fix_log_cfg(pc: CacheRef) -> FConfig {
    FConfig {
        partition: format!("log-journal-{PARTITION}"),
        items_per_blob: ITEMS_PER_BLOB,
        page_cache: pc,
        write_buffer: WRITE_BUFFER_SIZE,
        replay_buffer: REPLAY_BUFFER_SIZE,
    }
}

fn pc() -> CacheRef {
    CacheRef::new(PAGE_SIZE, LARGE_PAGE_CACHE_SIZE)
}

fn cur_fix_cfg(ctx: &impl Strategizer) -> CurrentConfig<EightCap, FConfig, Rayon> {
    let pc = pc();
    CurrentConfig {
        merkle: merkle_cfg(ctx),
        log: fix_log_cfg(pc),
        grafted_metadata_partition: format!("grafted-metadata-{PARTITION}"),
        translator: EightCap,
        init_cache: crate::common::INIT_CACHE_SIZE,
        init_buffer: NZUsize!(1 << 21),
        init_concurrency: THREADS,
    }
}

/// Number of pre-populated keys in the seeded database.
const NUM_KEYS: u64 = 1_000_000;

/// Random updates per batch. One update means each batch's chunk overlay covers ~1 / num_chunks
/// of the bitmap, forcing chain reads to walk deep before finding a matching layer.
const UPDATES_PER_BATCH: u64 = 1;

/// Number of batches grown during the untimed seed phase, producing a Db::status chain of this
/// depth that subsequent reads must walk through.
const PREBUILT_CHAIN: u64 = 10_000;

/// Number of additional batches to grow during the timed region.
const GROW_COUNTS: [u64; 1] = [100];

/// Updates per batch when each parent is applied before its child is merkleized.
const APPLIED_PARENT_UPDATES: u64 = 1_000;

/// Batches grown during the timed region when each parent is applied before its child is
/// merkleized.
const APPLIED_PARENT_BATCHES: u64 = 200;

/// Percent of each child's keys that its parent also wrote.
const OVERLAPS: [u64; 2] = [0, 100];

#[derive(Debug, Clone, Copy)]
enum CurrentVariant {
    UnorderedFixed32,
    OrderedFixed32,
    UnorderedFixed256,
    OrderedFixed256,
}

impl CurrentVariant {
    const fn name(self) -> &'static str {
        match self {
            Self::UnorderedFixed32 => "current::unordered::fixed::mmb chunk=32",
            Self::OrderedFixed32 => "current::ordered::fixed::mmb chunk=32",
            Self::UnorderedFixed256 => "current::unordered::fixed::mmb chunk=256",
            Self::OrderedFixed256 => "current::ordered::fixed::mmb chunk=256",
        }
    }
}

const CURRENT_VARIANTS: [CurrentVariant; 4] = [
    CurrentVariant::UnorderedFixed32,
    CurrentVariant::OrderedFixed32,
    CurrentVariant::UnorderedFixed256,
    CurrentVariant::OrderedFixed256,
];

/// Construct a Current database for `$variant`, bind it as `$db`, and execute `$body`.
macro_rules! with_current_db {
    ($ctx:expr, $variant:expr, |mut $db:ident| $body:expr) => {{
        macro_rules! init_db {
            ($DbType:ty) => {{
                #[allow(unused_mut)]
                let mut $db = <$DbType>::init($ctx.child("storage"), cur_fix_cfg(&$ctx), None)
                    .await
                    .unwrap();
                $body
            }};
        }
        match $variant {
            CurrentVariant::UnorderedFixed32 => init_db!(CurUFix32Mmb),
            CurrentVariant::OrderedFixed32 => init_db!(CurOFix32Mmb),
            CurrentVariant::UnorderedFixed256 => init_db!(CurUFix256Mmb),
            CurrentVariant::OrderedFixed256 => init_db!(CurOFix256Mmb),
        }
    }};
}

/// Run a chained-growth sequence with a pre-built deep chain.
///
/// `fork_child` bridges the generic trait and the concrete `new_batch` method on a merkleized
/// batch.
async fn run_chained_growth<
    F: merkle::Family,
    C: DbAny<Family = F, Key = Digest, Value = Digest>,
    Fork: Fn(&C::Merkleized) -> C::Batch,
>(
    db: C,
    grow: u64,
    fork_child: Fork,
) -> Duration {
    let db = seed_db(db, NUM_KEYS).await;
    let mut db = db.sync().await.unwrap();
    let mut rng = TestRng::new(99);

    // Pre-build a deep chain (untimed).
    let initial = write_random_updates(db.new_batch(), UPDATES_PER_BATCH, NUM_KEYS, &mut rng);
    let mut parent = initial.merkleize(&db).await.unwrap();
    for _ in 0..PREBUILT_CHAIN {
        let child_batch =
            write_random_updates(fork_child(&parent), UPDATES_PER_BATCH, NUM_KEYS, &mut rng);
        let child = child_batch.merkleize(&db).await.unwrap();
        db = db.apply_batch(parent).await.unwrap();
        parent = child;
    }

    // Flush buffered data so the timed region doesn't inherit setup fsync cost.
    db = db.commit().await.unwrap();
    db = db.sync().await.unwrap();

    // Timed: grow more batches on top of the pre-built chain.
    let start = Instant::now();
    for _ in 0..grow {
        let child_batch =
            write_random_updates(fork_child(&parent), UPDATES_PER_BATCH, NUM_KEYS, &mut rng);
        let child = child_batch.merkleize(&db).await.unwrap();
        black_box(child.root());
        db = db.apply_batch(parent).await.unwrap();
        parent = child;
    }
    let db = db.apply_batch(parent).await.unwrap();
    let total = start.elapsed();

    db.destroy().await.unwrap();
    total
}

/// Write an update for each seeded key index in `keys`.
fn write_keys<B, Db>(mut batch: B, keys: &[u64], rng: &mut TestRng) -> B
where
    B: UnmerkleizedBatch<Db, Key = Digest, Value = Digest>,
    Db: ?Sized,
{
    for idx in keys {
        let key = Sha256::hash(&[&idx.to_be_bytes()]);
        batch = batch.write(key, Some(make_fixed_value(rng)));
    }
    batch
}

/// Grow a chain in which each parent is applied after its child is created and before the child
/// is merkleized. `overlap` percent of each child's keys are keys its parent wrote.
async fn run_applied_parent<
    F: merkle::Family,
    C: DbAny<Family = F, Key = Digest, Value = Digest>,
    Fork: Fn(&C::Merkleized) -> C::Batch,
>(
    db: C,
    batches: u64,
    overlap: u64,
    fork_child: Fork,
) -> Duration {
    let db = seed_db(db, NUM_KEYS).await;
    let mut db = db.sync().await.unwrap();
    let mut rng = TestRng::new(99);

    // The first `shared` keys carry over from each parent to its child.
    let shared = (APPLIED_PARENT_UPDATES * overlap / 100) as usize;
    let mut keys: Vec<u64> = (0..APPLIED_PARENT_UPDATES)
        .map(|_| rng.next_u64() % NUM_KEYS)
        .collect();
    let mut parent = write_keys(db.new_batch(), &keys, &mut rng)
        .merkleize(&db)
        .await
        .unwrap();

    let start = Instant::now();
    for _ in 0..batches {
        for key in &mut keys[shared..] {
            *key = rng.next_u64() % NUM_KEYS;
        }
        let child_batch = write_keys(fork_child(&parent), &keys, &mut rng);
        db = db.apply_batch(parent).await.unwrap();
        let child = child_batch.merkleize(&db).await.unwrap();
        black_box(child.root());
        parent = child;
    }
    let db = db.apply_batch(parent).await.unwrap();
    let total = start.elapsed();

    db.destroy().await.unwrap();
    total
}

fn bench_chained_growth(c: &mut Criterion) {
    let runner = tokio::Runner::new(Config::default());
    for batches in GROW_COUNTS {
        for &variant in &CURRENT_VARIANTS {
            c.bench_function(
                &format!(
                    "{}/variant={} batches={batches}",
                    module_path!(),
                    variant.name()
                ),
                |b| {
                    b.to_async(&runner).iter_custom(|iters| async move {
                        let ctx = context::get::<Context>();
                        let mut total = Duration::ZERO;
                        for _ in 0..iters {
                            with_current_db!(ctx.child("storage"), variant, |mut db| {
                                total += run_chained_growth(db, batches, |p| p.new_batch()).await;
                            });
                        }
                        total
                    });
                },
            );
        }
    }
}

fn bench_applied_parent(c: &mut Criterion) {
    let runner = tokio::Runner::new(Config::default());
    let batches = APPLIED_PARENT_BATCHES;
    for overlap in OVERLAPS {
        for &variant in &CURRENT_VARIANTS {
            c.bench_function(
                &format!(
                    "{}::applied_parent/variant={} overlap={overlap} batches={batches}",
                    module_path!(),
                    variant.name()
                ),
                |b| {
                    b.to_async(&runner).iter_custom(|iters| async move {
                        let ctx = context::get::<Context>();
                        let mut total = Duration::ZERO;
                        for _ in 0..iters {
                            with_current_db!(ctx.child("storage"), variant, |mut db| {
                                total +=
                                    run_applied_parent(db, batches, overlap, |p| p.new_batch())
                                        .await;
                            });
                        }
                        total
                    });
                },
            );
        }
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_chained_growth, bench_applied_parent
}
