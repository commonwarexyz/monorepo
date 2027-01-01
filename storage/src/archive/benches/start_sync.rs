//! Per-call cost of a prunable archive's start_sync as retained sections, section size, and the
//! number of section views that readers still hold grow.

use super::utils::{
    Key, PREFIX, VALUE_CACHE_SIZE, Val, prunable_config, report_calls, typical_total,
};
use commonware_bench::Inputs;
use commonware_runtime::{
    Runner as _, Supervisor as _,
    mocks::{DelayedReadContext, Gated, Gates},
    tokio::{Config, Context, Runner},
};
use commonware_storage::{
    archive::{Archive as _, prunable},
    journal::segmented::value_cache::ValueCache,
    translator::TwoCap,
};
use commonware_utils::{
    TestRng,
    channel::{mpsc, oneshot},
    test_rng,
};
use criterion::{Criterion, criterion_group};
use futures::{executor::block_on, future::BoxFuture};
use rand::Rng;
use std::{
    num::NonZeroU64,
    thread,
    time::{Duration, Instant},
};

/// Size of each value in bytes.
const VALUE_SIZE: usize = 1024;

/// Retained sections.
fn n_sections() -> &'static [u64] {
    match Inputs::current() {
        Inputs::Smoke => &[16],
        Inputs::Standard => &[16, 256],
        // Each retained section keeps two blobs open, so 2048 sections need a descriptor
        // limit above the common default of 1024 (`ulimit -n`).
        Inputs::Full => &[16, 256, 2048],
    }
}

/// Items per section.
///
/// Setup writes one item per retained section and fills half of the newest one, so the timed
/// puts land in a section whose index already spans thousands of items at the larger size.
fn n_items() -> &'static [u64] {
    match Inputs::current() {
        Inputs::Smoke | Inputs::Standard => &[1024],
        Inputs::Full => &[1024, 65536],
    }
}

/// Views of the newest section that unfinished reads keep alive after the archive replaced them.
fn n_views() -> &'static [usize] {
    match Inputs::current() {
        Inputs::Smoke | Inputs::Standard => &[0],
        Inputs::Full => &[0, 64],
    }
}

/// What each iteration does around the timed call.
#[derive(Clone, Copy)]
enum Case {
    /// Request a sync with no write since the previous one.
    Clean,
    /// Put one item into the newest section, then time the request.
    Put,
    /// Put one item into the newest section, then time the request and its durability.
    PutDurable,
}

impl Case {
    const ALL: [Self; 3] = [Self::Put, Self::Clean, Self::PutDurable];

    const fn params(self) -> &'static str {
        match self {
            Self::Clean => "writes=0 wait=none",
            Self::Put => "writes=1 wait=none",
            Self::PutDurable => "writes=1 wait=durable",
        }
    }
}

/// The archive reads its blobs through gates, which let setup park a read for good.
type Archive = prunable::Archive<TwoCap, DelayedReadContext<Context>, Key, Val>;

/// A request to run `iters` iterations of a case and reply with the measured time.
type Request = (Case, u64, oneshot::Sender<Duration>);

/// Owns one archive on its own runtime thread for every sample of a configuration.
///
/// The criterion tokio executor starts a new runtime for each sample, which would rebuild the
/// archive and reset the sync state that start_sync accumulates across calls.
struct Driver {
    requests: mpsc::UnboundedSender<Request>,
    thread: thread::JoinHandle<()>,
}

impl Driver {
    /// Start the runtime thread and return once setup is done, so no sample includes it.
    fn new(sections: u64, items: NonZeroU64, views: usize) -> Self {
        let (requests, mut pending) = mpsc::unbounded_channel::<Request>();
        let (ready, initialized) = oneshot::channel();
        let thread = thread::spawn(move || {
            Runner::new(Config::default()).start(|ctx| async move {
                let (mut archive, mut workload) =
                    Workload::init(ctx.child("archive"), sections, items, views).await;
                ready.send(()).unwrap();
                while let Some((case, iters, reply)) = pending.recv().await {
                    let elapsed;
                    (archive, elapsed) = workload.run(archive, case, iters).await;
                    reply.send(elapsed).unwrap();
                }
                drop(workload);
                archive.destroy().await.unwrap();
            });
        });
        block_on(initialized).unwrap();
        Self { requests, thread }
    }

    fn measure(&self, case: Case, iters: u64) -> Duration {
        let (reply, elapsed) = oneshot::channel();
        self.requests.send((case, iters, reply)).unwrap();
        block_on(elapsed).unwrap()
    }

    fn finish(self) {
        drop(self.requests);
        self.thread.join().unwrap();
    }
}

/// Write position and inputs for the timed puts.
struct Workload {
    sections: u64,
    items: u64,
    next: u64,
    rng: TestRng,
    value: Val,
    calls: Vec<Duration>,

    /// Each parked read holds one section view until its gate opens.
    held: Vec<(BoxFuture<'static, Option<Val>>, Gated)>,
}

impl Workload {
    /// Fill `sections` sections, requesting a sync after each write as marshal does per block,
    /// then fill half of the newest section and leave `views` reads of it unfinished.
    async fn init(ctx: Context, sections: u64, items: NonZeroU64, views: usize) -> (Archive, Self) {
        let mut rng = test_rng();
        let mut value = vec![0u8; VALUE_SIZE];
        rng.fill_bytes(&mut value);
        let mut workload = Self {
            sections,
            items: items.get(),
            next: 0,
            rng,
            value,
            calls: Vec::new(),
            held: Vec::with_capacity(views),
        };

        // Retain one item in every section.
        let gates = Gates::default();
        let ctx = DelayedReadContext {
            inner: ctx,
            pending: gates.clone(),
        };
        let mut archive = Archive::init(
            ctx,
            prunable_config(PREFIX, items, None, Some(ValueCache::new(VALUE_CACHE_SIZE))),
        )
        .await
        .unwrap();
        for section in 0..sections {
            archive = archive
                .put(section * items.get(), workload.key(), &workload.value)
                .await
                .unwrap();
            let handle;
            (archive, handle) = archive.start_sync().await.unwrap();
            handle.await.unwrap();
        }

        // Fill half of the newest section.
        workload.next = (sections - 1) * items.get() + 1;
        for _ in 1..items.get() / 2 {
            archive = workload.put(archive).await;
        }
        archive = archive.sync().await.unwrap();

        // Each flush publishes a new version of the same section. Park a read of each
        // version at its first blob read to keep that version alive.
        for _ in 0..views {
            let index = workload.next;
            archive = workload.put(archive).await;
            let handle;
            (archive, handle) = archive.start_sync().await.unwrap();
            handle.await.unwrap();
            let reader = archive.reader();
            let gated = gates.arm();
            let mut read: BoxFuture<'static, Option<Val>> =
                Box::pin(async move { reader.get(index).await.unwrap() });
            assert!(
                futures::poll!(&mut read).is_pending(),
                "read must wait at the gate"
            );
            workload.held.push((read, gated));
        }
        (archive, workload)
    }

    fn key(&mut self) -> Key {
        let mut key = [0u8; 64];
        self.rng.fill_bytes(&mut key);
        Key::new(key)
    }

    /// Append one item to the newest section, keeping `sections` sections retained.
    async fn put(&mut self, mut archive: Archive) -> Archive {
        if self.next.is_multiple_of(self.items) {
            archive = archive
                .prune(self.next - (self.sections - 1) * self.items)
                .await
                .unwrap();
        }
        archive = archive
            .put(self.next, self.key(), &self.value)
            .await
            .unwrap();
        self.next += 1;
        archive
    }

    /// Run `iters` iterations of `case` and return the time of a typical call scaled to `iters`.
    async fn run(&mut self, mut archive: Archive, case: Case, iters: u64) -> (Archive, Duration) {
        self.calls.clear();
        for _ in 0..iters {
            if !matches!(case, Case::Clean) {
                archive = self.put(archive).await;
            }

            let start = Instant::now();
            let handle;
            (archive, handle) = archive.start_sync().await.unwrap();
            if matches!(case, Case::PutDurable) {
                handle.await.unwrap();
                self.calls.push(start.elapsed());
            } else {
                self.calls.push(start.elapsed());
                handle.await.unwrap();
            }
        }
        (archive, typical_total(&mut self.calls))
    }
}

fn bench_start_sync(c: &mut Criterion) {
    for &sections in n_sections() {
        for &items in n_items() {
            for &views in n_views() {
                // Build the archive only once a benchmark of this configuration runs.
                let mut driver = None;
                for case in Case::ALL {
                    let id = format!(
                        "{}/variant=prunable sections={sections} items={items} views={views} {}",
                        module_path!(),
                        case.params()
                    );
                    c.bench_function(&id, |b| {
                        let driver = driver.get_or_insert_with(|| {
                            Driver::new(sections, NonZeroU64::new(items).unwrap(), views)
                        });
                        b.iter_custom(|iters| driver.measure(case, iters));
                    });
                    report_calls(&id);
                }
                if let Some(driver) = driver {
                    driver.finish();
                }
            }
        }
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_start_sync
}
