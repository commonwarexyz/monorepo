//! Constantinople-shape harness: load+write+merkleize at 32k updates / 1M keys.
//!
//! Times the full per-block state pipeline (staged load, staged merkleize, root) on the
//! tokio runtime with EightCap, matching the production validator shape. Runs against the
//! `any` and `current` DBs listed below, over `mmb`. Prints per-iteration latency with a
//! load/merkleize phase split and the speculative root (a cross-binary parity check: any
//! optimization must reproduce identical roots).
//!
//! Usage:
//!   cargo bench -p commonware-storage --bench constantinople -- <db> [depth] [iters] [keys] [reads] [read_chunks] [updates] [threads] [page_cache] [policy]
//!
//! - db: one of "any::unordered::fixed::mmb", "any::ordered::fixed::mmb",
//!   "any::unordered::variable::mmb", "current::unordered::fixed::mmb",
//!   "current::ordered::fixed::mmb", or "current::ordered::variable::mmb", matching the qmdb
//!   criterion bench variant names (required; without it the harness no-ops so blanket
//!   `cargo bench --benches` invocations skip it)
//! - depth: number of pending ancestor batches under the timed batch
//! - iters: timed iterations (default 15)
//! - keys: total seeded keys (default 1,000,000)
//! - reads: keys loaded per batch (default 32,768)
//! - read_chunks: split reads into `stage` + `expand` chunks (default 1)
//! - updates: keys written per batch (default 32,768)
//! - threads: strategy pool threads (default 8)
//! - page_cache: page cache capacity in 4096-byte pages (default 131,072 = 512MiB, enough
//!   to hold the default working set; shrink it to measure miss-heavy regimes)
//! - policy: the floor policy of the timed merkleize (default "proportional"). "fixed" keeps
//!   up to one update per distinct key the timed batch writes, plus one, with unlimited skips.
//!   That is exactly the entry allowance a proportional walk has for the batch (every written
//!   key exists and nothing is deleted), so it moves the same updates through the fixed-limit
//!   decision path and reproduces the proportional roots. "fixed-bounded" keeps the same
//!   entries but passes at most updates inactive locations. Seeding, churn, and the pending
//!   ancestors always use the proportional policy.

use commonware_allocator::mimalloc;
use commonware_cryptography::{DigestOf, Hasher as _, Sha256};
use commonware_parallel::Rayon;
use commonware_runtime::{
    BLOB_PAGE_SIZE, Runner as _, Strategizer as _, Supervisor as _,
    buffer::paged::{CacheRef, page_size},
    tokio::{Config as RConfig, Context, Runner},
};
use commonware_storage::{
    journal::{
        authenticated::Config as MerkleConfig,
        contiguous::{fixed::Config as FConfig, variable::Config as VConfig},
    },
    merkle::mmb,
    qmdb::{
        any::{
            batch::Slot,
            ordered::fixed::Config as AnyOrderedConfig,
            unordered::{fixed::Config as AnyConfig, variable::Config as AnyVarConfig},
        },
        current::{
            ordered::{
                fixed::Config as CurrentOrderedConfig, variable::Config as CurrentOrderedVarConfig,
            },
            unordered::fixed::Config as CurrentConfig,
        },
        floor::Bounded,
    },
    translator::EightCap,
};
use commonware_utils::{NZU64, NZUsize, TestRng};
use rand::Rng;
use std::{
    collections::HashSet,
    hint::black_box,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    time::Instant,
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc::new(mimalloc::Config::DEFAULT);

type Digest = DigestOf<Sha256>;
const CHUNK_SIZE: usize = 32;
type AnyDb = commonware_storage::qmdb::any::unordered::fixed::Db<
    mmb::Family,
    Context,
    Digest,
    Digest,
    Sha256,
    EightCap,
    Rayon,
>;
type AnyMerkleized = std::sync::Arc<
    commonware_storage::qmdb::any::batch::MerkleizedBatch<
        mmb::Family,
        Digest,
        commonware_storage::qmdb::any::unordered::fixed::Update<Digest, Digest>,
        Rayon,
    >,
>;
type CurrentDb = commonware_storage::qmdb::current::unordered::fixed::Db<
    mmb::Family,
    Context,
    Digest,
    Digest,
    Sha256,
    EightCap,
    CHUNK_SIZE,
    Rayon,
>;
type CurrentMerkleized = std::sync::Arc<
    commonware_storage::qmdb::current::batch::MerkleizedBatch<
        mmb::Family,
        Digest,
        commonware_storage::qmdb::any::unordered::fixed::Update<Digest, Digest>,
        CHUNK_SIZE,
        Rayon,
    >,
>;
type AnyOrderedDb = commonware_storage::qmdb::any::ordered::fixed::Db<
    mmb::Family,
    Context,
    Digest,
    Digest,
    Sha256,
    EightCap,
    Rayon,
>;
type AnyOrderedMerkleized = std::sync::Arc<
    commonware_storage::qmdb::any::batch::MerkleizedBatch<
        mmb::Family,
        Digest,
        commonware_storage::qmdb::any::ordered::fixed::Update<Digest, Digest>,
        Rayon,
    >,
>;
type CurrentOrderedDb = commonware_storage::qmdb::current::ordered::fixed::Db<
    mmb::Family,
    Context,
    Digest,
    Digest,
    Sha256,
    EightCap,
    CHUNK_SIZE,
    Rayon,
>;
type CurrentOrderedMerkleized = std::sync::Arc<
    commonware_storage::qmdb::current::batch::MerkleizedBatch<
        mmb::Family,
        Digest,
        commonware_storage::qmdb::any::ordered::fixed::Update<Digest, Digest>,
        CHUNK_SIZE,
        Rayon,
    >,
>;

type CurrentOrderedVarDb = commonware_storage::qmdb::current::ordered::variable::Db<
    mmb::Family,
    Context,
    Digest,
    Digest,
    Sha256,
    EightCap,
    CHUNK_SIZE,
    Rayon,
>;
type CurrentOrderedVarMerkleized = std::sync::Arc<
    commonware_storage::qmdb::current::batch::MerkleizedBatch<
        mmb::Family,
        Digest,
        commonware_storage::qmdb::any::ordered::variable::Update<Digest, Digest>,
        CHUNK_SIZE,
        Rayon,
    >,
>;

type AnyVarDb = commonware_storage::qmdb::any::unordered::variable::Db<
    mmb::Family,
    Context,
    Digest,
    Digest,
    Sha256,
    EightCap,
    Rayon,
>;
type AnyVarMerkleized = std::sync::Arc<
    commonware_storage::qmdb::any::batch::MerkleizedBatch<
        mmb::Family,
        Digest,
        commonware_storage::qmdb::any::unordered::variable::Update<Digest, Digest>,
        Rayon,
    >,
>;

const PAGE_SIZE: NonZeroU16 = page_size(BLOB_PAGE_SIZE);
const PAGE_CACHE_PAGES: NonZeroUsize = NZUsize!(131_072);
const ITEMS_PER_BLOB: NonZeroU64 = NZU64!(10_000_000);
const WRITE_BUFFER: NonZeroUsize = NZUsize!(2 * 1024 * 1024);
const REPLAY_BUFFER: NonZeroUsize = NZUsize!(2 * 1024 * 1024);
const CHURN_BATCHES: u64 = 4;

struct Args {
    depth: u8,
    iters: usize,
    num_keys: u64,
    num_updates: u64,
    num_reads: u64,
    read_chunks: usize,
    policy: PolicyKind,
}

/// The floor policy of the timed merkleize.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PolicyKind {
    Proportional,
    Fixed,
    FixedBounded,
}

impl PolicyKind {
    const NAMES: &str = "proportional|fixed|fixed-bounded";

    fn parse(name: &str) -> Option<Self> {
        match name {
            "proportional" => Some(Self::Proportional),
            "fixed" => Some(Self::Fixed),
            "fixed-bounded" => Some(Self::FixedBounded),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Proportional => "proportional",
            Self::Fixed => "fixed",
            Self::FixedBounded => "fixed-bounded",
        }
    }

    /// The fixed limits for a batch that writes `distinct_keys` existing keys out of `updates`
    /// slots, or `None` for the proportional policy. The entries match the proportional walk's
    /// allowance for that batch: one per superseded update and one for the previous commit.
    const fn fixed(self, distinct_keys: usize, updates: u64) -> Option<Bounded> {
        let entries = distinct_keys + 1;
        match self {
            Self::Proportional => None,
            Self::Fixed => Some(Bounded {
                entries,
                skips: u64::MAX,
            }),
            Self::FixedBounded => Some(Bounded {
                entries,
                skips: updates,
            }),
        }
    }
}

fn key(i: u64) -> Digest {
    Sha256::hash(&[&i.to_be_bytes()])
}

fn gen_muts(rng: &mut TestRng, num_updates: u64, num_keys: u64) -> Vec<(Digest, Digest)> {
    (0..num_updates)
        .map(|_| {
            let idx = rng.next_u64() % num_keys;
            (key(idx), Sha256::hash(&[&rng.next_u32().to_be_bytes()]))
        })
        .collect()
}

fn report(db: &str, args: &Args, mut times_ms: Vec<f64>) {
    times_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p = |q: f64| times_ms[((times_ms.len() - 1) as f64 * q) as usize];
    let mean: f64 = times_ms.iter().sum::<f64>() / times_ms.len() as f64;
    println!(
        "RESULT db={db} depth={} reads={} read_chunks={} updates={} policy={} p10={:.2} p50={:.2} mean={:.2} max={:.2}",
        args.depth,
        args.num_reads,
        args.read_chunks,
        args.num_updates,
        args.policy.name(),
        p(0.1),
        p(0.5),
        mean,
        times_ms[times_ms.len() - 1]
    );
}

// One macro body for all db types: their batch APIs match but share no trait, and a bench does
// not warrant inventing one.
macro_rules! run_pipeline {
    ($db:ident, $args:ident, $label:literal, $merkleized:ty) => {{
        let args = $args;
        let db = $db;

        // Seed all keys in one committed batch.
        let seed_start = Instant::now();
        let mut rng = TestRng::new(42);
        let mut batch = db.new_batch();
        for i in 0..args.num_keys {
            batch = batch.write(key(i), Some(Sha256::hash(&[&rng.next_u32().to_be_bytes()])));
        }
        let merkleized = batch.merkleize(&db).await.unwrap();
        let db = db.apply_batch(merkleized).await.unwrap();
        let mut db = db.commit().await.unwrap();

        // Churn: overwrite batches so inactive ops accumulate above the floor.
        for _ in 0..CHURN_BATCHES {
            let mut batch = db.new_batch();
            for (k, v) in gen_muts(&mut rng, args.num_updates, args.num_keys) {
                batch = batch.write(k, Some(v));
            }
            let merkleized = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(merkleized).await.unwrap();
        }
        let db = db.commit().await.unwrap();
        let db = db.sync().await.unwrap();
        eprintln!("seed+churn done in {:?}", seed_start.elapsed());

        let mut rng = TestRng::new(99);
        let mut times_ms: Vec<f64> = Vec::with_capacity(args.iters);
        for iter in 0..args.iters {
            // Pending ancestors are rebuilt per iteration and never applied (untimed). The
            // whole chain is held alive: dropping an uncommitted ancestor before merkleize
            // loses its diff (the parent link is a Weak ref).
            let mut chain: Vec<$merkleized> = Vec::with_capacity(args.depth as usize);
            for _ in 0..args.depth {
                let mut b = chain
                    .last()
                    .map_or_else(|| db.new_batch(), |p| p.new_batch::<Sha256>());
                for (k, v) in gen_muts(&mut rng, args.num_updates, args.num_keys) {
                    b = b.write(k, Some(v));
                }
                chain.push(b.merkleize(&db).await.unwrap());
            }

            let reads = gen_muts(&mut rng, args.num_reads, args.num_keys);
            let keys: Vec<&Digest> = reads.iter().map(|(k, _)| k).collect();
            let mut indices: Vec<_> = (0..reads.len()).collect();
            for i in 0..args.num_updates as usize {
                let j = i + (rng.next_u64() as usize % (indices.len() - i));
                indices.swap(i, j);
            }
            let updated = &indices[..args.num_updates as usize];
            let mut slots = vec![Slot::Keep; reads.len()];
            for &slot in updated {
                slots[slot] = Slot::Put(reads[slot].1);
            }
            let distinct_keys = updated
                .iter()
                .map(|&slot| reads[slot].0)
                .collect::<HashSet<_>>()
                .len();
            let new_batch = || {
                chain
                    .last()
                    .map_or_else(|| db.new_batch(), |p| p.new_batch::<Sha256>())
            };

            // Timed: load all touched keys, merkleize the selected updates, and read the root. The
            // slots are computed before the timer starts.
            let start = Instant::now();
            let b = new_batch();
            let read_chunks = args.read_chunks.min(keys.len()).max(1);
            let chunk_len = keys.len().div_ceil(read_chunks);
            let mut chunks = keys.chunks(chunk_len);
            let first = chunks.next().expect("reads must be non-empty");
            let (mut staged, mut values) = b.stage(first, &db).await.unwrap();
            for chunk in chunks {
                let (next, _, more) = staged.expand(chunk, &db).await.unwrap();
                values.extend(more);
                staged = next;
            }
            black_box(&values);
            let t_load = start.elapsed();
            let merkleized = match args.policy.fixed(distinct_keys, args.num_updates) {
                None => staged.merkleize(slots, Vec::new(), &db).await.unwrap(),
                Some(mut bounded) => staged
                    .merkleize_with(slots, Vec::new(), &db, &mut bounded)
                    .await
                    .unwrap(),
            };
            let root = merkleized.root();
            let elapsed = start.elapsed();

            times_ms.push(elapsed.as_secs_f64() * 1000.0);
            println!(
                "iter={iter} ms={:.2} load={:.2} merkleize={:.2} root={root}",
                times_ms[iter],
                t_load.as_secs_f64() * 1000.0,
                (elapsed - t_load).as_secs_f64() * 1000.0
            );
        }

        report($label, &args, times_ms);
        db.destroy().await.unwrap();
    }};
}

fn main() {
    let raw: Vec<String> = std::env::args().filter(|a| a != "--bench").collect();
    // Run only when explicitly given a db argument. Blanket harness invocations (no positional
    // args, or libtest flags like `--list` or `--output-format bencher` from the benchmark CI)
    // must no-op so `cargo bench --benches` does not seed a million keys or panic on the flags.
    let Some(db_kind) = raw.get(1).cloned() else {
        return;
    };
    if db_kind.starts_with("--") {
        return;
    }
    let args = Args {
        depth: raw.get(2).and_then(|s| s.parse().ok()).unwrap_or(0),
        iters: raw.get(3).and_then(|s| s.parse().ok()).unwrap_or(15),
        num_keys: raw.get(4).and_then(|s| s.parse().ok()).unwrap_or(1_000_000),
        num_reads: raw.get(5).and_then(|s| s.parse().ok()).unwrap_or(32_768),
        read_chunks: raw.get(6).and_then(|s| s.parse().ok()).unwrap_or(1),
        num_updates: raw.get(7).and_then(|s| s.parse().ok()).unwrap_or(32_768),
        policy: raw.get(10).map_or(PolicyKind::Proportional, |name| {
            PolicyKind::parse(name).unwrap_or_else(|| panic!("policy: {}", PolicyKind::NAMES))
        }),
    };
    let threads: NonZeroUsize = raw
        .get(8)
        .and_then(|s| s.parse().ok())
        .unwrap_or(NZUsize!(8));
    let page_cache: NonZeroUsize = raw
        .get(9)
        .and_then(|s| s.parse().ok())
        .unwrap_or(PAGE_CACHE_PAGES);
    assert!(
        matches!(
            db_kind.as_str(),
            "any::unordered::fixed::mmb"
                | "any::ordered::fixed::mmb"
                | "any::unordered::variable::mmb"
                | "current::unordered::fixed::mmb"
                | "current::ordered::fixed::mmb"
                | "current::ordered::variable::mmb"
        ),
        "db: any::unordered::fixed::mmb|any::ordered::fixed::mmb|any::unordered::variable::mmb|current::unordered::fixed::mmb|current::ordered::fixed::mmb|current::ordered::variable::mmb"
    );
    assert!(
        args.iters > 0
            && args.num_keys > 0
            && args.num_updates > 0
            && args.num_reads >= args.num_updates,
        "iters, keys, and updates must be non-zero, and reads must be >= updates"
    );
    assert!(args.read_chunks > 0, "read_chunks must be non-zero");

    eprintln!(
        "constantinople db={db_kind} depth={} iters={} keys={} reads={} read_chunks={} updates={} threads={threads} page_cache={page_cache} policy={}",
        args.depth,
        args.iters,
        args.num_keys,
        args.num_reads,
        args.read_chunks,
        args.num_updates,
        args.policy.name()
    );

    Runner::new(RConfig::default()).start(|ctx| async move {
        let pc = CacheRef::new(PAGE_SIZE, page_cache);
        let merkle_config = MerkleConfig {
            partition: "constantinople-merkle-metadata".into(),
            replay_buffer: REPLAY_BUFFER,
            strategy: ctx.strategy(threads),
            resident_height: Default::default(),
        };
        let journal_config = FConfig {
            partition: "constantinople-log".into(),
            items_per_blob: ITEMS_PER_BLOB,
            page_cache: pc.clone(),
            write_buffer: WRITE_BUFFER,
            replay_buffer: REPLAY_BUFFER,
        };
        let var_journal_config = VConfig {
            partition: "constantinople-var-log".into(),
            items_per_section: ITEMS_PER_BLOB,
            compression: None,
            codec_config: ((), ()),
            page_cache: pc,
            write_buffer: WRITE_BUFFER,
            replay_buffer: REPLAY_BUFFER,
        };
        match db_kind.as_str() {
            "current::unordered::fixed::mmb" => {
                let cfg = CurrentConfig {
                    merkle: merkle_config,
                    log: journal_config,
                    grafted_metadata_partition: "constantinople-grafted-metadata".into(),
                    translator: EightCap,
                    init_scratch_partition: "constantinople-scratch".into(),
                    init_record_buffer: NZUsize!(64 << 20),
                    init_buffer: NZUsize!(1 << 21),
                    init_concurrency: threads,
                };
                let db = CurrentDb::init(ctx.child("db"), cfg, None).await.unwrap();
                run_pipeline!(
                    db,
                    args,
                    "current::unordered::fixed::mmb",
                    CurrentMerkleized
                )
            }
            "current::ordered::fixed::mmb" => {
                let cfg = CurrentOrderedConfig {
                    merkle: merkle_config,
                    log: journal_config,
                    grafted_metadata_partition: "constantinople-grafted-metadata".into(),
                    translator: EightCap,
                    init_scratch_partition: "constantinople-scratch".into(),
                    init_record_buffer: NZUsize!(64 << 20),
                    init_buffer: NZUsize!(1 << 21),
                    init_concurrency: threads,
                };
                let db = CurrentOrderedDb::init(ctx.child("db"), cfg, None)
                    .await
                    .unwrap();
                run_pipeline!(
                    db,
                    args,
                    "current::ordered::fixed::mmb",
                    CurrentOrderedMerkleized
                )
            }
            "current::ordered::variable::mmb" => {
                let cfg = CurrentOrderedVarConfig {
                    merkle: merkle_config,
                    log: var_journal_config,
                    grafted_metadata_partition: "constantinople-grafted-metadata".into(),
                    translator: EightCap,
                    init_scratch_partition: "constantinople-var-scratch".into(),
                    init_record_buffer: NZUsize!(64 << 20),
                    init_buffer: NZUsize!(1 << 21),
                    init_concurrency: threads,
                };
                let db = CurrentOrderedVarDb::init(ctx.child("db"), cfg, None)
                    .await
                    .unwrap();
                run_pipeline!(
                    db,
                    args,
                    "current::ordered::variable::mmb",
                    CurrentOrderedVarMerkleized
                )
            }
            "any::ordered::fixed::mmb" => {
                let cfg = AnyOrderedConfig {
                    merkle: merkle_config,
                    log: journal_config,
                    translator: EightCap,
                    init_scratch_partition: "constantinople-scratch".into(),
                    init_record_buffer: NZUsize!(64 << 20),
                    init_buffer: NZUsize!(1 << 21),
                    init_concurrency: threads,
                };
                let db = AnyOrderedDb::init(ctx.child("db"), cfg, None)
                    .await
                    .unwrap();
                run_pipeline!(db, args, "any::ordered::fixed::mmb", AnyOrderedMerkleized)
            }
            "any::unordered::variable::mmb" => {
                let cfg = AnyVarConfig {
                    merkle: merkle_config,
                    log: var_journal_config,
                    translator: EightCap,
                    init_scratch_partition: "constantinople-var-scratch".into(),
                    init_record_buffer: NZUsize!(64 << 20),
                    init_buffer: NZUsize!(1 << 21),
                    init_concurrency: threads,
                };
                let db = AnyVarDb::init(ctx.child("db"), cfg, None).await.unwrap();
                run_pipeline!(db, args, "any::unordered::variable::mmb", AnyVarMerkleized)
            }
            _ => {
                let cfg = AnyConfig {
                    merkle: merkle_config,
                    log: journal_config,
                    translator: EightCap,
                    init_scratch_partition: "constantinople-var-scratch".into(),
                    init_record_buffer: NZUsize!(64 << 20),
                    init_buffer: NZUsize!(1 << 21),
                    init_concurrency: threads,
                };
                let db = AnyDb::init(ctx.child("db"), cfg, None).await.unwrap();
                run_pipeline!(db, args, "any::unordered::fixed::mmb", AnyMerkleized)
            }
        }
    });
}
