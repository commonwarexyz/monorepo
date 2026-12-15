//! Benchmarks the read side of the lock between a database and the batches that read it.
//!
//! `call=guard` acquires an uncontended read guard and drops it. `call=get` reads one key through
//! an [any](commonware_storage::qmdb::any) batch that writes nothing, so every read takes a guard
//! and falls through to the database's applied state.

use commonware_bench::Inputs;
use commonware_cryptography::{Hasher as _, Sha256, sha256::Digest};
use commonware_glue::stateful::db::{DatabaseSet, Reader, Single};
use commonware_parallel::Sequential;
use commonware_runtime::{
    Runner as _, Supervisor as _,
    buffer::paged::{CacheRef, page_size},
    tokio::{Config, Context, Runner},
};
use commonware_storage::{
    journal::{authenticated, contiguous::fixed},
    merkle::mmr::Family as Mmr,
    qmdb::any::{Config as AnyConfig, unordered::fixed::Db as AnyDb},
    translator::EightCap,
};
use commonware_utils::{
    NZU64, NZUsize, TestRng,
    channel::mpsc::{UnboundedReceiver, unbounded_channel},
};
use criterion::{Criterion, criterion_group};
use rand::Rng as _;
use std::{
    fs,
    hint::black_box,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

/// Keys in the database.
fn keys() -> u64 {
    match Inputs::current() {
        Inputs::Smoke => 1_000,
        Inputs::Standard | Inputs::Full => 100_000,
    }
}

/// The database behind the cell.
type Db = AnyDb<Mmr, Context, Digest, Digest, Sha256, EightCap, Sequential>;

/// The read that is timed.
#[derive(Clone, Copy)]
enum Call {
    Guard,
    Get,
}

impl Call {
    const ALL: [Self; 2] = [Self::Guard, Self::Get];

    const fn name(self) -> &'static str {
        match self {
            Self::Guard => "guard",
            Self::Get => "get",
        }
    }
}

/// Asks the database owner to time `iters` calls.
struct Request {
    call: Call,
    iters: u64,
    reply: mpsc::Sender<Duration>,
}

/// The key at `index`.
fn key(index: u64) -> Digest {
    Sha256::hash(&[&index.to_be_bytes()])
}

/// The database's configuration. Its page cache holds the whole log, so a get pays for the lock
/// and in-memory work rather than disk latency.
fn config() -> AnyConfig<EightCap, fixed::Config, Sequential> {
    let page_cache = CacheRef::new(
        page_size(commonware_runtime::BLOB_PAGE_SIZE),
        NZUsize!(8_192),
    );
    AnyConfig {
        merkle: authenticated::Config {
            partition: "bench-merkle".into(),
            replay_buffer: NZUsize!(1 << 20),
            strategy: Sequential,
            resident_height: Default::default(),
        },
        log: fixed::Config {
            partition: "bench-log".into(),
            items_per_blob: NZU64!(65_536),
            page_cache,
            write_buffer: NZUsize!(1 << 20),
            replay_buffer: NZUsize!(1 << 20),
        },
        translator: EightCap,
        init_cache: None,
        init_buffer: NZUsize!(1 << 20),
        init_concurrency: NZUsize!(1),
    }
}

/// Open a database of `keys` keys.
async fn open(context: Context, keys: u64) -> Db {
    let db = Db::init(context.child("db"), config(), None).await.unwrap();
    let mut rng = TestRng::new(42);
    let mut batch = db.new_batch();
    for index in 0..keys {
        batch = batch.write(key(index), Some(key(rng.next_u64())));
    }
    let batch = batch.merkleize(&db).await.unwrap();
    db.apply_batch(batch).await.unwrap().commit().await.unwrap()
}

/// Own a database of `keys` keys on a dedicated runtime and serve `requests` until the sender
/// drops, then remove the worker's storage.
fn serve(keys: u64, mut requests: UnboundedReceiver<Request>) {
    // Reserve the directory before using it so cleanup can only remove our files.
    let runtime = Config::default();
    let directory = runtime.storage_directory().clone();
    fs::create_dir(&directory).unwrap();

    // Both measurements read from the same committed state.
    Runner::new(runtime).start(|context| async move {
        let set = Single::from(open(context.child("bench"), keys).await);
        let reader: Reader<Db> = DatabaseSet::<Context>::readers(&set);
        let batch = <Single<Db> as DatabaseSet<Context>>::new_batches(&reader)
            .await
            .unwrap();

        // Read keys in a random order fixed across runs.
        let mut rng = TestRng::new(7);
        let order: Vec<Digest> = (0..4096).map(|_| key(rng.next_u64() % keys)).collect();
        let mut next = 0;

        while let Some(Request { call, iters, reply }) = requests.recv().await {
            let start = Instant::now();
            match call {
                Call::Guard => {
                    for _ in 0..iters {
                        black_box(reader.read().await.unwrap());
                    }
                }
                Call::Get => {
                    for _ in 0..iters {
                        let key = &order[next % order.len()];
                        next += 1;
                        black_box(batch.get(key).await.unwrap());
                    }
                }
            }
            reply.send(start.elapsed()).unwrap();
        }
    });

    // The runtime has released the files. Reopening would replay the journal.
    fs::remove_dir_all(directory).unwrap();
}

fn bench_read(c: &mut Criterion) {
    let keys = keys();
    let mut worker = None;
    for call in Call::ALL {
        c.bench_function(
            &format!("{}/call={} keys={keys}", module_path!(), call.name()),
            |b| {
                // Both cases share the same database when selected.
                let (sender, _) = worker.get_or_insert_with(|| {
                    let (sender, receiver) = unbounded_channel();
                    (sender, thread::spawn(move || serve(keys, receiver)))
                });
                b.iter_custom(|iters| {
                    let (reply, response) = mpsc::channel();
                    sender.send(Request { call, iters, reply }).unwrap();
                    response.recv().unwrap()
                });
            },
        );
    }

    if let Some((sender, owner)) = worker {
        drop(sender);
        owner.join().unwrap();
    }
}

criterion_group! {
    name = benches;
    config = Criterion::default();
    targets = bench_read,
}
