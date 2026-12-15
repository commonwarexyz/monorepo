//! Per-call cost of a prunable archive's start_sync as the number of retained sections grows.

use super::utils::{Key, Val, prunable_config};
use commonware_bench::Inputs;
use commonware_runtime::{
    Runner as _, Supervisor as _,
    tokio::{Config, Context, Runner},
};
use commonware_storage::{
    archive::{Archive as _, prunable},
    translator::TwoCap,
};
use commonware_utils::{
    NZU64, TestRng,
    channel::{mpsc, oneshot},
    test_rng,
};
use criterion::{Criterion, criterion_group};
use futures::executor::block_on;
use rand::Rng;
use std::{
    num::NonZeroU64,
    thread,
    time::{Duration, Instant},
};

/// Items per section.
///
/// Setup writes one item per retained section, so its cost does not depend on this value. The
/// timed puts append to the newest section and roll over to a new one every
/// `ITEMS_PER_SECTION` puts.
const ITEMS_PER_SECTION: NonZeroU64 = NZU64!(1024);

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

type Archive = prunable::Archive<TwoCap, Context, Key, Val>;

/// A request to run `iters` iterations of a case and reply with the measured time.
type Request = (Case, u64, oneshot::Sender<Duration>);

/// Owns one archive on its own runtime thread for every sample of a section count.
///
/// The criterion tokio executor starts a new runtime for each sample, which would rebuild the
/// archive and reset the sync state that start_sync accumulates across calls.
struct Driver {
    requests: mpsc::UnboundedSender<Request>,
    thread: thread::JoinHandle<()>,
}

impl Driver {
    /// Start the runtime thread and return once setup is done, so no sample includes it.
    fn new(sections: u64) -> Self {
        let (requests, mut pending) = mpsc::unbounded_channel::<Request>();
        let (ready, initialized) = oneshot::channel();
        let thread = thread::spawn(move || {
            Runner::new(Config::default()).start(|ctx| async move {
                let (mut archive, mut workload) =
                    Workload::init(ctx.child("archive"), sections).await;
                ready.send(()).unwrap();
                while let Some((case, iters, reply)) = pending.recv().await {
                    let elapsed;
                    (archive, elapsed) = workload.run(archive, case, iters).await;
                    reply.send(elapsed).unwrap();
                }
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
    next: u64,
    rng: TestRng,
    value: Val,
}

impl Workload {
    /// Fill `sections` sections, requesting a sync after each write as marshal does per block.
    async fn init(ctx: Context, sections: u64) -> (Archive, Self) {
        let mut rng = test_rng();
        let mut value = vec![0u8; VALUE_SIZE];
        rng.fill_bytes(&mut value);
        let mut workload = Self {
            sections,
            next: 0,
            rng,
            value,
        };

        let mut archive = Archive::init(ctx, prunable_config(ITEMS_PER_SECTION, None))
            .await
            .unwrap();
        for section in 0..sections {
            let index = section * ITEMS_PER_SECTION.get();
            archive = archive
                .put(index, workload.key(), &workload.value)
                .await
                .unwrap();
            let handle;
            (archive, handle) = archive.start_sync().await.unwrap();
            handle.await.unwrap();
        }
        workload.next = (sections - 1) * ITEMS_PER_SECTION.get() + 1;
        (archive, workload)
    }

    fn key(&mut self) -> Key {
        let mut key = [0u8; 64];
        self.rng.fill_bytes(&mut key);
        Key::new(key)
    }

    /// Append one item to the newest section, keeping `sections` sections retained.
    async fn put(&mut self, mut archive: Archive) -> Archive {
        let ips = ITEMS_PER_SECTION.get();
        if self.next.is_multiple_of(ips) {
            archive = archive
                .prune(self.next - (self.sections - 1) * ips)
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

    /// Run `iters` iterations of `case` and return the time spent in the measured calls.
    async fn run(&mut self, mut archive: Archive, case: Case, iters: u64) -> (Archive, Duration) {
        let mut total = Duration::ZERO;
        for _ in 0..iters {
            if !matches!(case, Case::Clean) {
                archive = self.put(archive).await;
            }

            let start = Instant::now();
            let handle;
            (archive, handle) = archive.start_sync().await.unwrap();
            if matches!(case, Case::PutDurable) {
                handle.await.unwrap();
                total += start.elapsed();
            } else {
                total += start.elapsed();
                handle.await.unwrap();
            }
        }
        (archive, total)
    }
}

fn bench_start_sync(c: &mut Criterion) {
    for &sections in n_sections() {
        // Build the archive only once a benchmark of this section count runs.
        let mut driver = None;
        for case in Case::ALL {
            c.bench_function(
                &format!(
                    "{}/variant=prunable sections={sections} {}",
                    module_path!(),
                    case.params()
                ),
                |b| {
                    let driver = driver.get_or_insert_with(|| Driver::new(sections));
                    b.iter_custom(|iters| driver.measure(case, iters));
                },
            );
        }
        if let Some(driver) = driver {
            driver.finish();
        }
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_start_sync
}
