//! A scalable global allocator that keeps all its memory in one reservation, for long-lived,
//! highly concurrent programs.
//!
//! bcmalloc is a global allocator for Rust programs that run for a long time on many threads. It
//! reserves its address space once and never maps more, while the pages inside are only backed
//! as they are used and go back to the operating system when they fall idle. By default the
//! reservation is so large that a program does not run out of it. A program that wants a hard
//! ceiling on its memory picks the size with [`Capacity::Fixed`], and one that wants its memory
//! resident for its whole run can also back or pin the whole region before its first allocation
//! with [`Commit::Populate`] or [`Commit::Lock`]. Each thread allocates and frees through its own
//! heap without atomic instructions, and blocks freed on another thread go home in batches, one
//! compare-and-swap per batch. [DESIGN.md] explains how it works, and [BENCHMARKS.md] has every
//! measurement.
//!
//! Declare it as the global allocator, and the region is reserved the first time anything
//! allocates.
//!
//! ```
//! use commonware_allocator::bcmalloc::Bcmalloc;
//!
//! #[global_allocator]
//! static GLOBAL: Bcmalloc = Bcmalloc::new();
//!
//! let numbers: Vec<u64> = (0..1000).collect();
//! assert_eq!(numbers.iter().sum::<u64>(), 499_500);
//! ```
//!
//! To bound the region for your program, pass a [`Config`]. Every method is `const`, so the
//! configuration sits in the static.
//!
//! ```
//! use commonware_allocator::bcmalloc::{Bcmalloc, Capacity, Commit, Config};
//!
//! #[global_allocator]
//! static GLOBAL: Bcmalloc = Bcmalloc::with_config(
//!     Config::new()
//!         .capacity(Capacity::Fixed(8 << 30))
//!         .max_heaps(256)
//!         .commit(Commit::Lazy),
//! );
//!
//! let text = String::from("allocated from an 8 GiB region");
//! assert_eq!(GLOBAL.stats().unwrap().heaps_in_use, 1);
//! # drop(text);
//! ```
//!
//! The same allocator is available without the global hook. A [`Mapping`] owns a region, and
//! each thread takes a [`Heap`] from it.
//!
//! ```
//! use core::alloc::Layout;
//! use commonware_allocator::bcmalloc::{Capacity, Config, Mapping};
//!
//! let mapping = Mapping::new(&Config::new().capacity(Capacity::Fixed(64 << 20)).max_heaps(4))?;
//! let heap = mapping.region().heap().expect("a free heap");
//!
//! let layout = Layout::new::<[u64; 8]>();
//! let block = heap.alloc(layout).expect("memory");
//! // SAFETY: the block came from this region with this layout and is not used again.
//! unsafe { heap.dealloc(block, layout) };
//! # Ok::<(), commonware_allocator::bcmalloc::Error>(())
//! ```
//!
//! With the `bcmalloc-allocator-api` feature, the allocator also implements the standard
//! library's `Allocator` trait, which has been stable since Rust 1.100. A collection can then
//! take it as a parameter without it being the global allocator. A heap implements the trait too,
//! for code that wants one thread's heap.
//!
//! ```
//! # #[cfg(feature = "bcmalloc-allocator-api")] {
//! use commonware_allocator::bcmalloc::Bcmalloc;
//!
//! static ALLOCATOR: Bcmalloc = Bcmalloc::new();
//!
//! let mut numbers = Vec::new_in(&ALLOCATOR);
//! numbers.extend(0..1000_u32);
//! assert_eq!(numbers.iter().sum::<u32>(), 499_500);
//! # }
//! ```
//!
//! # Metrics
//!
//! With the `bcmalloc-metrics` feature, every heap counts its allocations and frees by size
//! class, the slabs it holds, and the slow paths it takes, and `Bcmalloc::metrics` sums the
//! counts into a snapshot that prints as a report. Only a heap's own thread writes its counters,
//! with plain adds on cache lines the allocator touches anyway, so the feature costs little enough
//! to leave on in production.
//!
//! ```rust,ignore
//! use commonware_allocator::bcmalloc::Bcmalloc;
//!
//! #[global_allocator]
//! static GLOBAL: Bcmalloc = Bcmalloc::new();
//!
//! if let Some(metrics) = GLOBAL.metrics() {
//!     eprintln!("{metrics}");
//! }
//! ```
//!
//! The C library in `allocator/bcmalloc/cabi` prints the same report at exit when it is built
//! with the feature and `BCMALLOC_SHOW_METRICS` is set.
//!
//! To export the statistics as metrics, `Bcmalloc::global` finds the region of the process's
//! global allocator, and each row of `METRICS` names a series with its help text and kind and
//! reads its value from that region's snapshots.
//!
//! # Configuration
//!
//! | Option       | Default  | What it does                                                                     |
//! | ------------ | -------- | -------------------------------------------------------------------------------- |
//! | `capacity`     | `Auto`   | `Fixed` is a hard limit on the size.                                             |
//! | `pin`          | 0        | Bytes to keep under `Commit::Lazy` instead of purging back to the OS.            |
//! | `prefault_pin` | off      | Back the shares of the pin with pages when the region is created.                |
//! | `max_heaps`  | 4096     | How many threads get a heap of their own.                                        |
//! | `commit`     | `Lazy`   | `Populate` backs every page now and `Lock` also pins them in RAM.                |
//! | `purge`      | `Inline` | `Manual` leaves giving memory back to the program's calls of `maintain`.         |
//! | `huge_pages` | on       | Huge pages on Linux for big heaps, big processes and big blocks. macOS has none. |
//! | `numa`       | on       | Splits the region between NUMA nodes on Linux machines with several.             |
//!
//! # Limits
//!
//! - The capacity is a hard limit. Nothing grows the region after start-up, and an allocation that
//!   does not fit fails. Through the global allocator, a failed allocation aborts the program.
//! - With [`Capacity::Auto`] the region is 16 TiB of address space on Linux and 1 TiB on macOS.
//!   On Linux it is less where the process has less: an eighth of its address space, what makes
//!   the whole reservation, with the slots of every heap, half of what a limit on the address
//!   space (`RLIMIT_AS`) leaves, and half of what the program may still lock if it has asked
//!   for its future memory to be locked. It is never less than 64 MiB, even where that is more
//!   than half. If the system still refuses, half is tried each time down to 64 MiB.
//!   [`Stats::capacity`] tells what the region got. A [`Capacity::Fixed`] region is the size it
//!   was asked to be or is not created at all. Under a small limit on locked memory, lower
//!   `max_heaps` too: every heap slot reserves about 290 KiB for its slot and its bins, which the
//!   limit counts.
//! - On Linux the region is reserved as memory that cannot be used and is made usable in steps as
//!   it is needed, so strict overcommit (`vm.overcommit_memory=2`), a limit on the process's
//!   data and locked memory only see what the program has used or pinned, in steps of at least
//!   4 MiB.
//!   Where the system only counts memory that is touched, which is how Linux comes, an end of
//!   the heap that grows a second time is made usable 64 MiB at a time. That costs nothing
//!   until it is touched, but a core dump lists it and an `mlockall(MCL_CURRENT)` that comes
//!   later backs it. Memory that was made usable stays so, which means that the commit charge
//!   follows the peak of the heap, and address space is never returned. [`Stats::committed`]
//!   tells how much is usable. A request for more than 4 MiB whose first place the system
//!   refuses to make usable is not tried in another place that is not usable yet.
//! - A program that locks the memory it has (`mlockall(MCL_CURRENT)`) under a finite
//!   `RLIMIT_MEMLOCK` needs a [`Capacity::Fixed`] region below that limit, because the kernel
//!   counts the whole reservation whether or not it holds pages.
//! - The parts of the region are fixed fractions of it, one for each NUMA node and on Linux two
//!   zones in each. A block of up to about a zone, 8 TiB of the default region on a Linux machine
//!   with one node, fits in its own part, and a larger one needs free chunks of the parts next
//!   to it.
//! - Alignments above 4 MiB are refused, and the allocation fails. A request aligned to more than
//!   64 KiB takes a run of whole chunks of its own, at least 128 KiB, whatever its size.
//! - Threads past `max_heaps` share a few spare heaps, one call at a time. They do not fail, but
//!   they allocate more slowly than threads with a heap of their own, so set `max_heaps` to the
//!   most threads the program runs at once.
//! - Idle memory goes back to the operating system from the allocator's slower operations, such as
//!   refilling a thread's cache, at most a millisecond of work and the rest of the 4 MiB of chunks
//!   it is on every 10 ms, and not from a thread of the allocator's own. A program that goes quiet
//!   keeps what it freed until it allocates enough to reach one of them, or until it calls
//!   [`Bcmalloc::maintain`] or [`Bcmalloc::trim`]. Neither reaches the heap of a thread that
//!   lives: its caches and up to 16 MiB of freed blocks of whole chunks stay until that thread's
//!   own slower operations return them, or it calls [`Bcmalloc::flush_thread`] or exits. A program with a thread or a task to spare calls
//!   [`Bcmalloc::maintain`] from it every 10 ms or so, and with [`Purge::Manual`] no allocation
//!   gives memory back itself. An allocation that finds nothing else free can still wait for the
//!   4 MiB of chunks that such a call is giving back.
//! - A pin, configured with [`Config::pin`], is a count and not a place. It applies under
//!   [`Commit::Lazy`] for both [`Capacity::Auto`] and [`Capacity::Fixed`]. The region
//!   gives nothing back while its chunks that are in use, or were freed and not given back since,
//!   are no more than the pin and 4 MiB, wherever they lie. Memory that was free while the region
//!   held no more goes back after the next free of chunks, [`Bcmalloc::maintain`] or
//!   [`Bcmalloc::trim`] that finds it holding more. On Linux the pin is made usable when the
//!   region is created, in equal shares of whole 4 MiB at each place where memory is first
//!   taken, and strict overcommit, a limit on the process's data or memory that the program
//!   locked ahead counts it from then on. A pin too small for a share at each place makes
//!   nothing usable early, and a share that the system refuses is made usable in steps, like
//!   the rest. With [`Config::prefault_pin`] the shares are also backed with pages then, with
//!   the metadata that describes them, on macOS too, scoped on Linux to the NUMA nodes in the
//!   CPU affinity of the thread that creates the region. Populated shares are counted in
//!   [`Stats::resident`] from creation and can be reclaimed if the region grows above its pin
//!   elsewhere. [`Stats::pinned`] and [`Stats::resident`] tell the pin and the count.
//! - A region backed up front with `Commit::Populate` or `Commit::Lock` keeps every page and
//!   gives nothing back. So does any region once the kernel refuses to take pages back, as it does
//!   for memory the program has locked, for example with `mlockall`.
//! - A fork copies the allocator as it is at that moment. The global allocator makes sure that
//!   no thread is giving pages back just then, so the child gives memory back and allocates as
//!   its parent does. What stays behind are the heaps of the parent's other threads, which the
//!   child has no thread for: they and the blocks in their caches stay taken, a fixed amount
//!   that the child cannot use. If threads of the parent held every spare heap at the fork, a
//!   thread of the child that has no heap of its own waits for one without end. The turn to
//!   make memory usable, the lock on the list of regions and the mark of a thread that is
//!   creating a region name their holder by its process id. A child whose process id is that of
//!   a holder it inherited waits for it without end. That can be the first process of a new
//!   process id namespace, whose id is 1, when the id of its parent is 1 too, or a later
//!   descendant that gets the id of an ancestor again. A fork does not copy memory locks, so the
//!   pages of a [`Commit::Lock`] region are not pinned in the child.
//!   A [`Region`] that a program maps itself is not watched: a
//!   child forked while one of its threads was in a purge pass gives no memory back from then
//!   on, and a request for chunks that fails there may wait without end. A child that calls
//!   `exec` right away, as most do, is not affected either way. A fork from a signal handler
//!   that interrupted the allocator is not supported.
//! - A library that holds the allocator must not be unloaded while a thread that used it lives.
//! - A [`Bcmalloc`] that is not a `static` keeps its region and its thread-specific key for the
//!   life of the process when it is dropped.
//! - It builds for 64-bit Linux and macOS. Other Unix systems are untested, and other systems,
//!   Windows among them, are refused at compile time.
//! - The `bcmalloc-allocator-api` feature needs Rust 1.100, where the standard library's
//!   `Allocator` trait became stable.
//!
//! # Testing
//!
//! The lock-free code is checked with loom (`just test-loom`), the unsafe code with Miri under
//! strict provenance (`just bcmalloc-miri` in `allocator/`), and the allocator and its chunk bitmap
//! with the fuzz targets in `allocator/fuzz` (`just fuzz allocator/fuzz`), which compare them
//! against reference models. DESIGN.md and BENCHMARKS.md sit in `allocator/bcmalloc` with the
//! benchmark suites and a C library to preload, and the recipes in `allocator/justfile` run them.
//!
//! [DESIGN.md]: https://github.com/commonwarexyz/monorepo/blob/main/allocator/bcmalloc/DESIGN.md
//! [BENCHMARKS.md]: https://github.com/commonwarexyz/monorepo/blob/main/allocator/bcmalloc/BENCHMARKS.md

// A mapping takes zeroed memory for its atomics, and a zeroed loom atomic is not valid. So loom
// builds export no mapping, only the models build regions, and the code that sets one up is unused.
#![cfg_attr(
    feature = "loom",
    allow(
        dead_code,
        reason = "loom builds have no mapping to build a region with"
    )
)]

#[cfg(feature = "bcmalloc-allocator-api")]
mod allocator;
mod cache;
mod chunks;
mod config;
mod frontier;
#[cfg(not(feature = "loom"))]
mod global;
mod heap;
#[cfg(feature = "bcmalloc-metrics")]
mod metrics;
mod region;
mod size_class;
mod slab;
mod sync;
mod sys;
#[cfg(any(test, feature = "fuzz"))]
pub mod testing;
#[cfg(not(feature = "loom"))]
mod tls;

pub use config::{Capacity, Commit, Config, Purge};
#[cfg(not(feature = "loom"))]
pub use global::Bcmalloc;
pub use heap::Heap;
#[cfg(feature = "bcmalloc-metrics")]
pub use metrics::{ClassMetrics, Events, Kind, METRICS, Metric, Metrics};
#[cfg(not(feature = "loom"))]
pub use region::Mapping;
pub use region::{Error, Region, Stats};
pub use size_class::{MAX_ALIGN, MAX_SMALL};
