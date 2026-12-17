//! Benchmarks the serving snapshot a QMDB database captures once per durability barrier.
//!
//! Each cycle follows Glue's QMDB finalization order. Sync submission flushes the
//! pages capture needs. The actor publishes without waiting for durability.
//!
//! ```text
//! apply x batches -> start_sync -> snapshot -> publish -> await sync -> prune
//! ```
//!
//! `op` selects capture, the first apply after it, or sync submission.
//! `held` counts the snapshots kept across that step. Zero drops each snapshot
//! immediately and one keeps just the newest.
//!
//! `size` is the number of keys for the keyed families and the number of writes
//! used to seed the others. A batch can append journal records in addition to the
//! requested writes. The printed bounds describe readable operations, except for
//! compact databases, which report the inactivity floor and tip and store witnesses.

use crate::common::{
    AnyUFixDb, CurUFixDb, Digest, ImmFixDb, KeylessDb, PAGE_CACHE_SIZE, PAGE_SIZE,
    REPLAY_BUFFER_SIZE, THREADS, WRITE_BUFFER_SIZE, any_fix_cfg_with, cur_fix_cfg_with,
    imm_fix_cfg_with, keyless_cfg_with, make_fixed_value, write_random_updates,
};
use commonware_bench::Inputs;
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_parallel::Rayon;
use commonware_runtime::{
    Handle, Runner as _, Strategizer as _, Supervisor as _,
    buffer::paged::CacheRef,
    tokio::{Config, Context, Runner},
};
use commonware_storage::{
    journal::contiguous::variable::Config as VConfig,
    merkle::{Location, mmr::Family as Mmr},
    qmdb::{
        any::traits::{DbAny, UnmerkleizedBatch as _},
        keyless::variable::{CompactConfig, CompactDb},
    },
};
use commonware_utils::{
    NZU64, TestRng,
    channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
};
use criterion::{Criterion, SamplingMode, criterion_group};
use std::{
    any::Any,
    collections::VecDeque,
    num::NonZeroU64,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// Writes requested in each measured batch.
const WRITES: u64 = 8;

/// Items per journal blob.
const ITEMS_PER_BLOB: NonZeroU64 = NZU64!(8_192);

/// Batches applied between two captures.
const BATCHES: [u64; 2] = [1, 16];

/// Numbers of the newest snapshots kept alive while the reported step runs.
const HELD: [usize; 3] = [0, 1, 8];

/// Maximum writes per batch while seeding.
const SEED_CHUNK: u64 = 1 << 20;

/// Criterion samples per benchmark.
const SAMPLES: usize = 100;

/// Warm-up and measurement time per benchmark. Keep this short because each timed step requires a
/// full cycle of database work.
const BUDGET: Duration = Duration::from_millis(1);

/// A captured snapshot, kept alive only to be dropped later.
type Snapshot = Box<dyn Any>;

/// Workload sizes for each input profile.
fn sizes() -> &'static [u64] {
    match Inputs::current() {
        Inputs::Smoke => &[1_000],
        Inputs::Standard => &[10_000, 100_000, 1_000_000],
        Inputs::Full => &[10_000, 100_000, 1_000_000, 10_000_000],
    }
}

/// The step of a cycle whose time is reported.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Capture,
    Apply,
    Sync,
}

impl Op {
    const ALL: [Self; 3] = [Self::Capture, Self::Apply, Self::Sync];

    const fn name(self) -> &'static str {
        match self {
            Self::Capture => "capture",
            Self::Apply => "apply",
            Self::Sync => "sync_start",
        }
    }
}

/// A database driven through the capture schedule.
trait Subject: Sized + 'static {
    /// The benchmark's `variant` parameter.
    const NAME: &'static str;

    /// Seed a fresh database for the given workload size.
    async fn open(context: Context, size: u64) -> Self;

    /// Build and merkleize a batch of [WRITES] writes, then time the apply alone.
    async fn apply(self, rng: &mut TestRng) -> (Self, Duration);

    /// Capture a snapshot. Returns the time of the capture alone.
    async fn snapshot(self) -> (Self, Snapshot, Duration);

    async fn start_sync(self) -> (Self, Handle<()>);

    /// Retire inactive operations or witnesses when pruning is due.
    async fn prune(self) -> Self;

    /// Readable operation range, or the floor and tip for a compact database.
    fn bounds(&self) -> (u64, u64);

    async fn destroy(self);
}

/// The key of operation `index`.
fn key(index: u64) -> Digest {
    Sha256::hash(&[&index.to_be_bytes()])
}

/// A value for keyless operations.
fn bytes(rng: &mut TestRng) -> Vec<u8> {
    make_fixed_value(rng).as_ref().to_vec()
}

/// The inactivity floor that keeps the newest `size` operations of a database ending at `end`.
fn trailing_floor(current: Location<Mmr>, end: u64, size: u64) -> Location<Mmr> {
    current.max(Location::new(end.saturating_sub(size)))
}

/// Whether `floor` is at least one blob of operations past the logical start.
fn prunable(start: u64, floor: Location<Mmr>) -> bool {
    *floor >= start + ITEMS_PER_BLOB.get()
}

/// Capture through a keyed database's inherent snapshot.
trait Capture: DbAny<Family = Mmr, Key = Digest, Value = Digest> + 'static {
    /// The benchmark's `variant` parameter.
    const NAME: &'static str;

    async fn create(context: Context) -> Self;

    async fn capture(self) -> (Self, Snapshot, Duration);
}

impl Capture for AnyUFixDb<Mmr> {
    const NAME: &'static str = "any::unordered::fixed::mmr";
    async fn create(context: Context) -> Self {
        let cfg = any_fix_cfg_with(&context, ITEMS_PER_BLOB, PAGE_CACHE_SIZE);
        Self::init(context.child("storage"), cfg, None)
            .await
            .unwrap()
    }

    async fn capture(self) -> (Self, Snapshot, Duration) {
        let start = Instant::now();
        let (db, snapshot) = self.snapshot().await.unwrap();
        let elapsed = start.elapsed();
        (db, Box::new(snapshot), elapsed)
    }
}

impl Capture for CurUFixDb<Mmr> {
    const NAME: &'static str = "current::unordered::fixed::mmr";
    async fn create(context: Context) -> Self {
        let cfg = cur_fix_cfg_with(&context, ITEMS_PER_BLOB);
        Self::init(context.child("storage"), cfg, None)
            .await
            .unwrap()
    }

    async fn capture(self) -> (Self, Snapshot, Duration) {
        let start = Instant::now();
        let (db, snapshot) = self.snapshot().await.unwrap();
        let elapsed = start.elapsed();
        (db, Box::new(snapshot), elapsed)
    }
}

/// The keyed families, which update random existing keys and move their own inactivity floor.
struct Keyed<D> {
    db: D,
    size: u64,
}

impl<D: Capture> Subject for Keyed<D> {
    const NAME: &'static str = D::NAME;

    async fn open(context: Context, size: u64) -> Self {
        let mut db = D::create(context).await;
        let mut rng = TestRng::new(42);
        let mut next = 0;
        while next < size {
            let end = (next + SEED_CHUNK).min(size);
            let mut batch = db.new_batch();
            for index in next..end {
                batch = batch.write(key(index), Some(make_fixed_value(&mut rng)));
            }
            let batch = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(batch).await.unwrap();
            next = end;
        }
        let db = db.commit().await.unwrap();
        Self { db, size }
    }

    async fn apply(self, rng: &mut TestRng) -> (Self, Duration) {
        let Self { db, size } = self;
        let batch = write_random_updates(db.new_batch(), WRITES, size, rng);
        let batch = batch.merkleize(&db).await.unwrap();
        let start = Instant::now();
        let db = db.apply_batch(batch).await.unwrap();
        (Self { db, size }, start.elapsed())
    }

    async fn snapshot(self) -> (Self, Snapshot, Duration) {
        let Self { db, size } = self;
        let (db, snapshot, elapsed) = db.capture().await;
        (Self { db, size }, snapshot, elapsed)
    }

    async fn start_sync(self) -> (Self, Handle<()>) {
        let Self { db, size } = self;
        let (db, handle) = db.start_sync().await.unwrap();
        (Self { db, size }, handle)
    }

    async fn prune(self) -> Self {
        let Self { mut db, size } = self;
        let floor = db.sync_boundary();
        if prunable(*db.bounds().start, floor) {
            db = db.prune(floor).await.unwrap();
        }
        Self { db, size }
    }

    fn bounds(&self) -> (u64, u64) {
        let bounds = self.db.bounds();
        (*bounds.start, *bounds.end)
    }

    async fn destroy(self) {
        self.db.destroy().await.unwrap();
    }
}

/// The immutable family, which sets fresh keys and keeps the newest `size` operations above its
/// declared floor.
struct Immutable {
    db: ImmFixDb<Mmr>,
    size: u64,
    next: u64,
}

impl Subject for Immutable {
    const NAME: &'static str = "immutable::fixed::mmr";

    async fn open(context: Context, size: u64) -> Self {
        let cfg = imm_fix_cfg_with(&context, ITEMS_PER_BLOB);
        let mut db = ImmFixDb::<Mmr>::init(context.child("storage"), cfg, None)
            .await
            .unwrap();
        let mut rng = TestRng::new(42);
        let mut next = 0;
        while next < size {
            let end = (next + SEED_CHUNK).min(size);
            let mut batch = db.new_batch();
            for index in next..end {
                batch = batch.set(key(index), make_fixed_value(&mut rng));
            }
            let batch = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(batch).await.unwrap();
            next = end;
        }
        let db = db.commit().await.unwrap();
        Self { db, size, next }
    }

    async fn apply(self, rng: &mut TestRng) -> (Self, Duration) {
        let Self { db, size, mut next } = self;
        let floor = trailing_floor(db.inactivity_floor(), *db.bounds().end, size);
        let mut batch = db.new_batch().with_inactivity_floor(floor);
        for _ in 0..WRITES {
            batch = batch.set(key(next), make_fixed_value(rng));
            next += 1;
        }
        let batch = batch.merkleize(&db).await.unwrap();
        let start = Instant::now();
        let db = db.apply_batch(batch).await.unwrap();
        (Self { db, size, next }, start.elapsed())
    }

    async fn snapshot(self) -> (Self, Snapshot, Duration) {
        let Self { db, size, next } = self;
        let start = Instant::now();
        let (db, snapshot) = db.snapshot().await.unwrap();
        let elapsed = start.elapsed();
        (Self { db, size, next }, Box::new(snapshot), elapsed)
    }

    async fn start_sync(self) -> (Self, Handle<()>) {
        let Self { db, size, next } = self;
        let (db, handle) = db.start_sync().await.unwrap();
        (Self { db, size, next }, handle)
    }

    async fn prune(self) -> Self {
        let Self { mut db, size, next } = self;
        let floor = db.inactivity_floor();
        if prunable(*db.bounds().start, floor) {
            db = db.prune(floor).await.unwrap();
        }
        Self { db, size, next }
    }

    fn bounds(&self) -> (u64, u64) {
        let bounds = self.db.bounds();
        (*bounds.start, *bounds.end)
    }

    async fn destroy(self) {
        self.db.destroy().await.unwrap();
    }
}

/// The keyless family, which appends and keeps the newest `size` operations above its declared
/// floor.
struct Keyless {
    db: KeylessDb<Mmr>,
    size: u64,
}

impl Subject for Keyless {
    const NAME: &'static str = "keyless::variable::mmr";

    async fn open(context: Context, size: u64) -> Self {
        let cfg = keyless_cfg_with(&context, ITEMS_PER_BLOB);
        let mut db = KeylessDb::<Mmr>::init(context.child("storage"), cfg, None)
            .await
            .unwrap();
        let mut rng = TestRng::new(42);
        let mut next = 0;
        while next < size {
            let end = (next + SEED_CHUNK).min(size);
            let mut batch = db.new_batch();
            for _ in next..end {
                batch = batch.append(bytes(&mut rng));
            }
            let batch = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(batch).await.unwrap();
            next = end;
        }
        let db = db.commit().await.unwrap();
        Self { db, size }
    }

    async fn apply(self, rng: &mut TestRng) -> (Self, Duration) {
        let Self { db, size } = self;
        let floor = trailing_floor(db.inactivity_floor(), *db.bounds().end, size);
        let mut batch = db.new_batch().with_inactivity_floor(floor);
        for _ in 0..WRITES {
            batch = batch.append(bytes(rng));
        }
        let batch = batch.merkleize(&db).await.unwrap();
        let start = Instant::now();
        let db = db.apply_batch(batch).await.unwrap();
        (Self { db, size }, start.elapsed())
    }

    async fn snapshot(self) -> (Self, Snapshot, Duration) {
        let Self { db, size } = self;
        let start = Instant::now();
        let (db, snapshot) = db.snapshot().await.unwrap();
        let elapsed = start.elapsed();
        (Self { db, size }, Box::new(snapshot), elapsed)
    }

    async fn start_sync(self) -> (Self, Handle<()>) {
        let Self { db, size } = self;
        let (db, handle) = db.start_sync().await.unwrap();
        (Self { db, size }, handle)
    }

    async fn prune(self) -> Self {
        let Self { mut db, size } = self;
        let floor = db.inactivity_floor();
        if prunable(*db.bounds().start, floor) {
            db = db.prune(floor).await.unwrap();
        }
        Self { db, size }
    }

    fn bounds(&self) -> (u64, u64) {
        let bounds = self.db.bounds();
        (*bounds.start, *bounds.end)
    }

    async fn destroy(self) {
        self.db.destroy().await.unwrap();
    }
}

/// A compact keyless database, which retains one witness per applied batch and no operations.
type Compact = CompactDb<Mmr, Context, Vec<u8>, Sha256, Rayon>;

/// Seed the compact database with `size` writes. Every [ITEMS_PER_BLOB] batches,
/// prune witnesses below the inactivity floor.
struct CompactSubject {
    db: Compact,
    size: u64,
    /// Batches applied since the last prune.
    applied: u64,
}

impl Subject for CompactSubject {
    const NAME: &'static str = "compact::keyless::mmr";

    async fn open(context: Context, size: u64) -> Self {
        let cfg = CompactConfig {
            strategy: context.strategy(THREADS),
            witness: VConfig {
                partition: "bench-compact-witness".into(),
                items_per_section: ITEMS_PER_BLOB,
                compression: None,
                codec_config: ((0..=10000).into(), ()),
                page_cache: CacheRef::new(PAGE_SIZE, PAGE_CACHE_SIZE),
                write_buffer: WRITE_BUFFER_SIZE,
                replay_buffer: REPLAY_BUFFER_SIZE,
            },
        };
        let mut db = Compact::init(context.child("storage"), cfg, None)
            .await
            .unwrap();
        let mut rng = TestRng::new(42);
        let mut next = 0;
        while next < size {
            let end = (next + SEED_CHUNK).min(size);
            let mut batch = db.new_batch();
            for _ in next..end {
                batch = batch.append(bytes(&mut rng));
            }
            let batch = batch.merkleize(&db).await.unwrap();
            db = db.apply_batch(batch).await.unwrap();
            next = end;
        }
        let db = db.commit().await.unwrap();
        Self {
            db,
            size,
            applied: 0,
        }
    }

    async fn apply(self, rng: &mut TestRng) -> (Self, Duration) {
        let Self { db, size, applied } = self;
        let floor = trailing_floor(db.inactivity_floor(), *db.size(), size);
        let mut batch = db.new_batch().with_inactivity_floor(floor);
        for _ in 0..WRITES {
            batch = batch.append(bytes(rng));
        }
        let batch = batch.merkleize(&db).await.unwrap();
        let start = Instant::now();
        let db = db.apply_batch(batch).await.unwrap();
        let elapsed = start.elapsed();
        let applied = applied + 1;
        (Self { db, size, applied }, elapsed)
    }

    async fn snapshot(self) -> (Self, Snapshot, Duration) {
        let Self { db, size, applied } = self;
        let start = Instant::now();
        let (db, snapshot) = db.snapshot().await.unwrap();
        let elapsed = start.elapsed();
        (Self { db, size, applied }, Box::new(snapshot), elapsed)
    }

    async fn start_sync(self) -> (Self, Handle<()>) {
        let Self { db, size, applied } = self;
        let (db, handle) = db.start_sync().await.unwrap();
        (Self { db, size, applied }, handle)
    }

    async fn prune(self) -> Self {
        let Self { db, size, applied } = self;
        if applied < ITEMS_PER_BLOB.get() {
            return Self { db, size, applied };
        }
        let floor = db.inactivity_floor();
        let db = db.prune(floor).await.unwrap();
        Self {
            db,
            size,
            applied: 0,
        }
    }

    fn bounds(&self) -> (u64, u64) {
        (*self.db.inactivity_floor(), *self.db.size())
    }

    async fn destroy(self) {
        self.db.destroy().await.unwrap();
    }
}

/// A request to the thread that owns the database.
enum Request {
    /// Run `iters` cycles and reply with the summed time of `op`.
    Run {
        batches: u64,
        held: usize,
        op: Op,
        iters: u64,
        reply: mpsc::Sender<Duration>,
    },
    /// Print the distribution of the cycles run since the last report under `id`.
    Report { id: String, reply: mpsc::Sender<()> },
}

/// Run one cycle and return the time of `op`.
async fn cycle<S: Subject>(
    mut subject: S,
    rng: &mut TestRng,
    batches: u64,
    held: usize,
    op: Op,
    snapshots: &mut VecDeque<Snapshot>,
) -> (S, Duration) {
    let mut reported = Duration::ZERO;

    // Apply the batches of one barrier interval. Only the first follows a capture.
    for index in 0..batches {
        let elapsed;
        (subject, elapsed) = subject.apply(rng).await;
        if index == 0 && op == Op::Apply {
            reported = elapsed;
        }
    }

    // Submit the sync before capture so full and partial pages flush together.
    let start = Instant::now();
    let (subject, handle) = subject.start_sync().await;
    if op == Op::Sync {
        reported = start.elapsed();
    }

    // Capture and publish, keeping the newest `held` snapshots.
    let (subject, snapshot, elapsed) = subject.snapshot().await;
    if op == Op::Capture {
        reported = elapsed;
    }
    snapshots.push_back(snapshot);
    while snapshots.len() > held {
        snapshots.pop_front();
    }

    // Wait for durability outside the reported time.
    handle.await.unwrap();
    (subject.prune().await, reported)
}

/// Open a database of `size` operations and log how long seeding took.
async fn open<S: Subject>(context: &Context, size: u64) -> S {
    let start = Instant::now();
    let subject = S::open(context.child("bench"), size).await;
    eprintln!(
        "setup variant={} size={size} secs={:.1} bounds={:?} dir={}",
        S::NAME,
        start.elapsed().as_secs_f64(),
        subject.bounds(),
        std::env::temp_dir().display(),
    );
    subject
}

/// Run the selected schedules on one database until the sender drops.
fn serve<S: Subject>(size: u64, mut requests: UnboundedReceiver<Request>) {
    Runner::new(Config::default()).start(|context| async move {
        let mut current = open::<S>(&context, size).await;
        let mut rng = TestRng::new(7);
        let mut snapshots = VecDeque::new();
        let mut schedule = None;
        let mut samples = Vec::new();
        while let Some(request) = requests.recv().await {
            match request {
                Request::Run {
                    batches,
                    held,
                    op,
                    iters,
                    reply,
                } => {
                    // Fill the window of held snapshots before the first reported cycle.
                    if schedule != Some((batches, held)) {
                        schedule = Some((batches, held));
                        snapshots.clear();
                        for _ in 0..=held {
                            (current, _) =
                                cycle(current, &mut rng, batches, held, op, &mut snapshots).await;
                        }
                    }
                    let mut total = Duration::ZERO;
                    for _ in 0..iters {
                        let elapsed;
                        (current, elapsed) =
                            cycle(current, &mut rng, batches, held, op, &mut snapshots).await;
                        samples.push(elapsed);
                        total += elapsed;
                    }
                    reply.send(total).unwrap();
                }
                Request::Report { id, reply } => {
                    if !samples.is_empty() {
                        samples.sort();
                        let at = |q: f64| samples[((samples.len() - 1) as f64 * q) as usize];
                        eprintln!(
                            "cycles id={id} n={} p50={:?} p99={:?} max={:?} bounds={:?}",
                            samples.len(),
                            at(0.5),
                            at(0.99),
                            at(1.0),
                            current.bounds(),
                        );
                    }
                    samples.clear();
                    reply.send(()).unwrap();
                }
            }
        }
        drop(snapshots);
        current.destroy().await;
    });
}

/// Send `request` to the database's thread and wait for its reply.
fn call<T>(
    sender: &UnboundedSender<Request>,
    request: impl FnOnce(mpsc::Sender<T>) -> Request,
) -> T {
    let (reply, response) = mpsc::channel();
    sender.send(request(reply)).unwrap();
    response.recv().unwrap()
}

/// Benchmark every schedule against one database of `size` operations.
fn bench_subject<S: Subject>(c: &mut Criterion, size: u64) {
    // Start a runtime only if Criterion selects a schedule for this database.
    let mut worker = None;
    let mut group = c.benchmark_group(module_path!());
    group
        .sample_size(SAMPLES)
        .sampling_mode(SamplingMode::Flat)
        .warm_up_time(BUDGET)
        .measurement_time(BUDGET);
    for batches in BATCHES {
        for held in HELD {
            for op in Op::ALL {
                let id = format!(
                    "variant={} size={size} batches={batches} held={held} op={}",
                    S::NAME,
                    op.name()
                );
                let mut ran = false;
                group.bench_function(&id, |b| {
                    let (sender, _) = worker.get_or_insert_with(|| {
                        let (sender, receiver) = unbounded_channel();
                        (sender, thread::spawn(move || serve::<S>(size, receiver)))
                    });
                    ran = true;
                    b.iter_custom(|iters| {
                        call(sender, |reply| Request::Run {
                            batches,
                            held,
                            op,
                            iters,
                            reply,
                        })
                    });
                });
                if ran {
                    let (sender, _) = worker.as_ref().unwrap();
                    let id = format!("{}/{id}", module_path!());
                    call(sender, |reply| Request::Report { id, reply });
                }
            }
        }
    }
    group.finish();
    if let Some((sender, owner)) = worker {
        drop(sender);
        owner.join().unwrap();
    }
}

fn bench_snapshot(c: &mut Criterion) {
    for &size in sizes() {
        bench_subject::<Keyed<AnyUFixDb<Mmr>>>(c, size);
        bench_subject::<Keyed<CurUFixDb<Mmr>>>(c, size);
        bench_subject::<Immutable>(c, size);
        bench_subject::<Keyless>(c, size);
        bench_subject::<CompactSubject>(c, size);
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default();
    targets = bench_snapshot,
}
