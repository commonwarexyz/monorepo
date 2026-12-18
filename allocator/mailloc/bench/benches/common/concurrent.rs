//! Workloads where several threads share memory, free each other's blocks or live next to each
//! other in the address space.

#![allow(
    clippy::disallowed_types,
    reason = "the workloads behind benchmarks.json hand blocks between threads through std's Mutex"
)]

use super::{
    churn::WIDE,
    harness::{Block, Outcome, Rng, Scale, empty_slots, parallel, raw_alloc, raw_free},
};
use std::{
    hint::black_box,
    sync::{
        Mutex,
        atomic::{AtomicPtr, Ordering},
        mpsc,
    },
    thread,
    time::Instant,
};

/// The server simulation from the Larson benchmark. Each thread owns a table of blocks,
/// and every generation its table passes to a brand new thread, which frees blocks that another
/// thread allocated. This is the pattern of a thread pool that keeps replacing its workers.
pub(crate) fn larson(scale: Scale) -> Outcome {
    const THREADS: usize = 8;
    let generations = scale.ops(40);
    let ops = 100_000;
    let mut tables: Vec<_> = (0..THREADS).map(|_| empty_slots(1000)).collect();
    let start = Instant::now();
    for generation in 0..generations {
        tables = thread::scope(|scope| {
            let handles: Vec<_> = tables
                .into_iter()
                .enumerate()
                .map(|(id, mut table)| {
                    scope.spawn(move || {
                        let mut rng = Rng::new((generation * THREADS + id) as u64 + 1);
                        for _ in 0..ops {
                            let slot = rng.below(table.len());
                            table[slot] = Some(Block::new(rng.between(16, 1024)));
                        }
                        table
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
    }
    let elapsed = start.elapsed();
    drop(tables);
    Outcome::Throughput {
        ops: (generations * THREADS * ops) as u64,
        elapsed,
    }
}

/// Threads in a ring hand batches of blocks to the next thread, which frees them. Every free is
/// remote, and the batches are big enough that the hand-off itself is not the bottleneck.
pub(crate) fn ring(threads: usize, scale: Scale) -> Outcome {
    const BATCH: usize = 256;
    const QUEUE: usize = 4;
    let rounds = scale.ops(4000);
    let mailboxes: Vec<Mutex<Vec<Vec<Block>>>> =
        (0..threads).map(|_| Mutex::new(Vec::new())).collect();
    parallel(threads, |id| {
        let mut rng = Rng::new(id as u64 + 100);
        let next = &mailboxes[(id + 1) % threads];
        let (mut sent, mut received) = (0, 0);
        while sent < rounds || received < rounds {
            let batch = mailboxes[id].lock().unwrap().pop();
            let mut idle = batch.is_none();
            if let Some(batch) = batch {
                drop(black_box(batch));
                received += 1;
            }
            if sent < rounds && next.lock().unwrap().len() < QUEUE {
                let batch = (0..BATCH)
                    .map(|_| Block::new(rng.between(16, 512)))
                    .collect();
                next.lock().unwrap().push(batch);
                sent += 1;
                idle = false;
            }
            if idle {
                thread::yield_now();
            }
        }
        (rounds * BATCH) as u64
    })
}

/// A producer sends blocks over a channel and a consumer frees them, one pair per two threads.
pub(crate) fn channel_pairs(pairs: usize, scale: Scale) -> Outcome {
    let messages = scale.ops(1_000_000);
    let (senders, receivers): (Vec<_>, Vec<_>) =
        (0..pairs).map(|_| mpsc::sync_channel::<Block>(512)).unzip();
    let senders = Mutex::new(senders.into_iter().map(Some).collect::<Vec<_>>());
    let receivers = Mutex::new(receivers.into_iter().map(Some).collect::<Vec<_>>());
    parallel(pairs * 2, |id| {
        let pair = id / 2;
        if id % 2 == 0 {
            let sender = senders.lock().unwrap()[pair].take().unwrap();
            let mut rng = Rng::new(id as u64 + 5);
            for _ in 0..messages {
                sender.send(Block::new(rng.between(32, 512))).unwrap();
            }
            0
        } else {
            let receiver = receivers.lock().unwrap()[pair].take().unwrap();
            for block in receiver {
                black_box(&block);
            }
            messages as u64
        }
    })
}

/// Threads swap blocks through one shared table, so a block is freed by whichever thread draws
/// its slot next. Every thread frees blocks of every other thread at random.
pub(crate) fn shared_table(threads: usize, scale: Scale) -> Outcome {
    let ops = scale.ops(2_000_000);
    let slots: Vec<AtomicPtr<u8>> = (0..4096)
        .map(|_| AtomicPtr::new(std::ptr::null_mut()))
        .collect();
    let outcome = parallel(threads, |id| {
        let mut rng = Rng::new(id as u64 + 300);
        for _ in 0..ops {
            let size = rng.between(16, 4096);
            let block = raw_alloc(size);
            // SAFETY: every block holds its own size in its first eight bytes, and the
            // allocation is at least 16 bytes.
            unsafe { block.cast::<usize>().write(size) };
            let old = slots[rng.below(slots.len())].swap(block, Ordering::AcqRel);
            if !old.is_null() {
                // SAFETY: the swap made this thread the only owner of the old block.
                let size = unsafe { old.cast::<usize>().read() };
                raw_free(old, size);
            }
        }
        ops as u64
    });
    for slot in &slots {
        let old = slot.swap(std::ptr::null_mut(), Ordering::AcqRel);
        if !old.is_null() {
            // SAFETY: as above, and the threads are done.
            raw_free(old, unsafe { old.cast::<usize>().read() });
        }
    }
    outcome
}

/// Every thread starts, does a little work and exits, so the cost of claiming and releasing a heap
/// shows.
pub(crate) fn thread_lifecycle(scale: Scale) -> Outcome {
    const THREADS: usize = 8;
    let waves = scale.ops(400);
    let start = Instant::now();
    for wave in 0..waves {
        thread::scope(|scope| {
            for id in 0..THREADS {
                scope.spawn(move || {
                    let mut rng = Rng::new((wave * THREADS + id) as u64 + 1);
                    let mut live = empty_slots(64);
                    for _ in 0..2000 {
                        let slot = rng.below(live.len());
                        live[slot] = Some(Block::new(rng.between(16, 1024)));
                    }
                });
            }
        });
    }
    Outcome::Throughput {
        ops: (waves * THREADS * 2000) as u64,
        elapsed: start.elapsed(),
    }
}

/// A program that starts its workers at once. Twice as many threads as the machine has cores
/// start together, and each builds a working set of 4 MiB in blocks of 16 bytes to 16 KiB, writes
/// to every block and then frees them all. The first pass is the one that tells: every thread
/// asks for memory that the allocator has not handed out before, at the same moment. One
/// operation is a block.
pub(crate) fn worker_start(scale: Scale) -> Outcome {
    let threads = 2 * thread::available_parallelism().map_or(1, usize::from);
    let target = scale.ops(4 << 20);
    parallel(threads, |id| {
        let mut rng = Rng::new(0x57 + id as u64);
        let mut live = Vec::new();
        let mut bytes = 0;
        while bytes < target {
            let size = WIDE.pick(&mut rng);
            let block = Block::new(size);
            block.touch_pages();
            bytes += size;
            live.push(block);
        }
        live.len() as u64
    })
}

/// How many times a false sharing workload allocates and frees an object per thread.
const OBJECTS: usize = 100_000;

/// How many times a false sharing workload writes to an object before it frees it.
const WRITES: usize = 8_000;

/// Allocates an object of 8 bytes, writes to it [`WRITES`] times and frees it, `objects` times. The
/// object is small so that neighbouring objects of different threads can share a cache line. The
/// allocation in every round is what lets the allocator decide where the object goes. A program
/// that allocated once and then only wrote would score the same with every allocator.
fn scratch_loop(objects: usize) -> u64 {
    for _ in 0..objects {
        let object = Block::new(8);
        for i in 0..WRITES {
            object.touch(i as u8);
        }
    }
    (objects * WRITES) as u64
}

/// The passive false sharing test from the Hoard paper. The main thread allocates one small
/// object per thread, which sit side by side, and hands one to each thread. Each thread frees the
/// object it was given and then repeatedly allocates a small object, writes to it and frees it. An
/// allocator that puts the freed object on the freeing thread's free list gives that thread the
/// same line as the thread that got the next object, and the writes of the two fight over it.
/// Throughput is in writes, so a pass of 8 threads is 6.4 billion.
pub(crate) fn cache_scratch(threads: usize, scale: Scale) -> Outcome {
    let objects = scale.ops(OBJECTS);
    let given = Mutex::new(
        (0..threads)
            .map(|_| Some(Block::new(8)))
            .collect::<Vec<_>>(),
    );
    parallel(threads, |id| {
        drop(given.lock().unwrap()[id].take());
        scratch_loop(objects)
    })
}

/// The active false sharing test from the Hoard paper. Each thread repeatedly allocates a small
/// object, writes to it and frees it. An allocator that hands neighbouring blocks to different
/// threads makes them fight over a line, and one that gives each thread its own memory does not.
/// Throughput is in writes.
pub(crate) fn cache_thrash(threads: usize, scale: Scale) -> Outcome {
    let objects = scale.ops(OBJECTS);
    parallel(threads, |_| scratch_loop(objects))
}
