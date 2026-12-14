//! Runs bcmalloc under limits that the operating system puts on a process. Limits are set for the
//! whole process, so this is a test binary of its own, whose tests take turns.

#![cfg(all(
    feature = "bcmalloc",
    target_os = "linux",
    not(feature = "loom"),
    not(miri),
    commonware_stability_WIP,
    not(any(
        commonware_stability_ALPHA,
        commonware_stability_BETA,
        commonware_stability_GAMMA,
        commonware_stability_DELTA,
        commonware_stability_EPSILON,
        commonware_stability_RESERVED
    ))
))]
#![allow(
    clippy::disallowed_types,
    reason = "commonware-allocator does not depend on commonware-utils, whose locks the lint prefers"
)]

use commonware_allocator::bcmalloc::{Bcmalloc, Capacity, Config, Heap, Mapping};
use core::{alloc::Layout, ptr::NonNull, time::Duration};
use std::{collections::BTreeMap, sync::Mutex, thread};

const MIB: usize = 1 << 20;

/// Held by the test that has a limit set.
static LIMITED: Mutex<()> = Mutex::new(());

/// Sets the soft limit on `resource` and returns the limit it had. glibc gives resources a type of
/// their own and musl gives them `c_int`, so they come in as `c_int` and go out as either.
fn limit(resource: libc::c_int, bytes: libc::rlim_t) -> libc::rlim_t {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the pointers are valid for the calls.
    unsafe {
        assert_eq!(libc::getrlimit(resource as _, &raw mut limit), 0);
        let before = limit.rlim_cur;
        limit.rlim_cur = bytes.min(limit.rlim_max);
        assert_eq!(libc::setrlimit(resource as _, &raw const limit), 0);
        before
    }
}

/// Sets the soft limit on the size of the process's data, which counts every private writable
/// mapping, and returns the limit it had.
fn limit_data(bytes: libc::rlim_t) -> libc::rlim_t {
    limit(libc::RLIMIT_DATA as libc::c_int, bytes)
}

#[test]
fn a_limit_on_address_space_sizes_the_region_that_the_allocator_picks() {
    let _turn = LIMITED.lock().unwrap();
    // The limit counts what the process has mapped already, which is far less than this.
    let before = limit(libc::RLIMIT_AS as libc::c_int, 32 << 30);
    let mapping = Mapping::new(&Config::new().max_heaps(4));
    limit(libc::RLIMIT_AS as libc::c_int, before);
    let mapping = mapping.expect("a region that fits the limit");
    let capacity = mapping.region().stats().capacity;
    // Half of what the limit left, so that the program's own mappings still fit.
    assert!(
        (8 << 30..=16 << 30).contains(&capacity),
        "{capacity} bytes under a 32 GiB limit"
    );
    let heap = mapping.region().heap().unwrap();
    let layout = Layout::from_size_align(MIB, 16).unwrap();
    let block = heap.alloc(layout).unwrap();
    // SAFETY: the block is live with this layout and freed once.
    unsafe { heap.dealloc(block, layout) };
}

/// How many bytes of address space the process has mapped now.
fn address_space_now() -> libc::rlim_t {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages = statm.split_whitespace().next().unwrap();
    // SAFETY: sysconf has no preconditions.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as libc::rlim_t;
    pages.parse::<libc::rlim_t>().unwrap() * page
}

#[test]
fn a_limit_on_address_space_bounds_the_whole_reservation_with_the_default_heaps() {
    let _turn = LIMITED.lock().unwrap();
    let left: libc::rlim_t = 4 << 30;
    let before = limit(libc::RLIMIT_AS as libc::c_int, address_space_now() + left);
    let mapping = Mapping::new(&Config::new());
    limit(libc::RLIMIT_AS as libc::c_int, before);
    let mapping = mapping.expect("a region that fits the limit");
    let capacity = mapping.region().stats().capacity as libc::rlim_t;
    // Every one of the 4096 heap slots of the default reserves 281 KiB for its bins, 1.1 GiB in
    // all, and that comes out of the half of the limit that the region may take.
    assert!(
        (left / 8..left / 2 - (1 << 30)).contains(&capacity),
        "{capacity} bytes of chunks under a limit that leaves {left}"
    );
}

#[test]
fn an_end_grows_in_small_steps_under_a_limit_on_data_and_by_64_mib_without_one() {
    let _turn = LIMITED.lock().unwrap();
    let config = Config::new()
        .capacity(Capacity::Fixed(8 << 30))
        .max_heaps(4);
    let mapping = Mapping::new(&config).unwrap();
    let region = mapping.region();
    let heap = region.heap().unwrap();
    let layout = Layout::from_size_align(MIB, 16).unwrap();
    let mut blocks = Vec::new();
    // A limit that is far away still counts every byte that is made usable, so the steps stay
    // an eighth of what is committed, 4 MiB at the least.
    let before = limit_data(data_now() + (4 << 30));
    for _ in 0..20 {
        blocks.push(heap.alloc(layout).expect("room under the limit"));
    }
    let limited = region.stats().committed;
    limit_data(before);
    assert!(limited <= 40 * MIB, "{limited} bytes for 20 MiB of blocks");
    // Without a limit, where the system charges memory when it is touched, the next step of the
    // same end is 64 MiB. A system that does not say how it charges counts as one that charges
    // memory when it is committed, as the allocator takes it.
    let overcommits = std::fs::read_to_string("/proc/sys/vm/overcommit_memory")
        .is_ok_and(|mode| matches!(mode.as_str(), "0" | "1" | "0\n" | "1\n"));
    if before == libc::RLIM_INFINITY && overcommits {
        while region.stats().committed == limited {
            blocks.push(heap.alloc(layout).expect("room in the region"));
            assert!(blocks.len() < 64, "no step in 64 MiB of blocks");
        }
        let grown = region.stats().committed - limited;
        assert!(grown >= 64 * MIB, "a step of {grown} bytes");
    }
    for block in blocks {
        // SAFETY: the block is live with this layout and freed once.
        unsafe { heap.dealloc(block, layout) };
    }
}

/// How many bytes of data the process has now, as the limit on it counts them.
fn data_now() -> libc::rlim_t {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with("VmData:"));
    let kilobytes = line
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap();
    kilobytes.parse::<libc::rlim_t>().unwrap() * 1024
}

#[test]
fn a_limit_on_data_leaves_room_for_one_heap_when_a_step_of_them_does_not_fit() {
    let _turn = LIMITED.lock().unwrap();
    let config = Config::new()
        .capacity(Capacity::Fixed(1 << 30))
        .max_heaps(512);
    let mapping = Mapping::new(&config).unwrap();
    let region = mapping.region();
    let mut heaps: Vec<_> = (0..64).map(|_| region.heap().unwrap()).collect();
    // The next step would commit 64 heap slots with their bins, about 18 MiB, and the limit
    // has room for a dozen.
    let before = limit_data(data_now() + 4 * MIB as libc::rlim_t);
    let heap = region.heap();
    limit_data(before);
    heaps.push(heap.expect("the one heap slot that fits the limit"));
    let layout = Layout::from_size_align(100, 8).unwrap();
    for heap in &heaps[63..] {
        let block = heap.alloc(layout).unwrap();
        // SAFETY: the block is live with this layout and freed once.
        unsafe { heap.dealloc(block, layout) };
    }
}

#[test]
fn a_free_whose_heap_the_system_refuses_to_commit_leaves_errno_as_it_was() {
    let _turn = LIMITED.lock().unwrap();
    let allocator = Bcmalloc::with_config(
        Config::new()
            .capacity(Capacity::Fixed(1 << 30))
            .max_heaps(4),
    );
    let block = allocator.malloc(100);
    assert!(!block.is_null());
    let address = block.expose_provenance();
    // A thread with no heap of its own tries to commit one for the free, which the limit
    // refuses, and then frees through the region.
    let errno = thread::scope(|scope| {
        scope
            .spawn(|| {
                let before = limit_data(data_now());
                // SAFETY: the location is the calling thread's errno, and the address is that of
                // a live block of this allocator, which is freed once.
                let errno = unsafe {
                    *libc::__errno_location() = libc::EDOM;
                    allocator.free_unsized(NonNull::new_unchecked(
                        core::ptr::with_exposed_provenance_mut(address),
                    ));
                    *libc::__errno_location()
                };
                limit_data(before);
                errno
            })
            .join()
            .unwrap()
    });
    assert_eq!(errno, libc::EDOM);
}

/// Sets the calling thread's errno to EDOM, runs `free`, and returns the errno it leaves.
fn errno_after(free: impl FnOnce()) -> libc::c_int {
    // SAFETY: the location is the calling thread's errno.
    unsafe { *libc::__errno_location() = libc::EDOM };
    free();
    // SAFETY: as above.
    unsafe { *libc::__errno_location() }
}

/// A region with one part, so that the slabs of one chunk of every heap come from the same end of
/// committed memory.
fn one_part() -> Mapping {
    let config = Config::new()
        .capacity(Capacity::Fixed(1 << 30))
        .max_heaps(4)
        .huge_pages(false)
        .numa(false);
    Mapping::new(&config).unwrap()
}

/// Allocates from `heap` until the region has no chunk left that is usable without a commit,
/// which the caller's limit on data refuses. The blocks are never freed.
fn use_up(heap: &Heap<'_>) {
    let layout = Layout::from_size_align(8192, 8).unwrap();
    let mut blocks = 0;
    while heap.alloc(layout).is_some() {
        blocks += 1;
        // Half of the region's capacity.
        assert!(blocks < 1 << 16, "the limit did not bind");
    }
}

#[test]
fn a_free_that_sends_a_block_home_without_memory_for_a_message_leaves_errno_as_it_was() {
    let _turn = LIMITED.lock().unwrap();
    let mapping = one_part();
    let region = mapping.region();
    let owner = region.heap().unwrap();
    let sender = region.heap().unwrap();
    let layout = Layout::from_size_align(1024, 8).unwrap();
    let block = owner.alloc(layout).unwrap();

    // The sender needs a message to send the block home, and a slab for it, which the limit
    // refuses.
    let before = limit_data(data_now());
    use_up(&owner);
    // SAFETY: the block is live with this layout and freed once.
    let errno = errno_after(|| unsafe { sender.dealloc(block, layout) });
    limit_data(before);
    assert_eq!(errno, libc::EDOM);
}

#[test]
fn a_free_that_overflows_a_bin_without_memory_for_a_message_leaves_errno_as_it_was() {
    let _turn = LIMITED.lock().unwrap();
    let mapping = one_part();
    let region = mapping.region();
    let owner = region.heap().unwrap();
    let sender = region.heap().unwrap();
    // Blocks of this size go into the bin of whichever heap frees them.
    let layout = Layout::from_size_align(256, 8).unwrap();
    let blocks: Vec<_> = (0..1024).map(|_| owner.alloc(layout).unwrap()).collect();

    // The sender's bin overflows, and sending its oldest half home needs a message, whose slab
    // the limit refuses.
    let before = limit_data(data_now());
    use_up(&owner);
    let errno = errno_after(|| {
        for block in blocks {
            // SAFETY: the block is live with this layout and freed once.
            unsafe { sender.dealloc(block, layout) };
        }
    });
    limit_data(before);
    assert_eq!(errno, libc::EDOM);
}

#[test]
fn a_free_that_sends_a_big_block_to_a_heap_nobody_holds_leaves_errno_as_it_was() {
    let _turn = LIMITED.lock().unwrap();
    let mapping = one_part();
    let region = mapping.region();
    let owner = region.heap().unwrap();
    let sender = region.heap().unwrap();

    // Blocks of this size are too big to wait in an outbox, and a slab of them is eight chunks
    // aligned to its size. The owner also holds blocks of a slab it has not filled, so a full
    // slab is not its only active one and goes back to the region once it empties.
    let layout = Layout::from_size_align(64 << 10, 8).unwrap();
    let mut slabs: BTreeMap<usize, Vec<NonNull<u8>>> = BTreeMap::new();
    for _ in 0..20 {
        let block = owner.alloc(layout).unwrap();
        slabs
            .entry(block.as_ptr().addr() >> 19)
            .or_default()
            .push(block);
    }
    let mut slab = slabs
        .into_values()
        .find(|blocks| blocks.len() == 8)
        .expect("a slab whose every block the test holds");

    // A huge block with a locked page, whose chunks the system refuses to discard.
    let huge = Layout::from_size_align(16 * MIB, 16).unwrap();
    let locked = owner.alloc(huge).unwrap();
    // SAFETY: the page lies in a live block.
    if unsafe { libc::mlock(locked.as_ptr().cast(), 1) } != 0 {
        // A limit on locked memory of zero leaves nothing to lock.
        return;
    }

    // The owner frees every block of the slab but one, and the huge block, and lets go of its
    // heap. The huge block's chunks age.
    let last = slab.pop().unwrap();
    for block in slab {
        // SAFETY: the block is live with this layout and freed once.
        unsafe { owner.dealloc(block, layout) };
    }
    // SAFETY: as above.
    unsafe { owner.dealloc(locked, huge) };
    drop(owner);
    thread::sleep(Duration::from_millis(50));

    // The last block goes home on its own, and sending it to a heap that nobody holds reads the
    // heap's mail at once. The slab empties and goes back, which runs the purge.
    // SAFETY: as above.
    let errno = errno_after(|| unsafe { sender.dealloc(last, layout) });
    assert_eq!(errno, libc::EDOM);
}

#[test]
fn a_free_that_posts_a_full_message_to_a_heap_nobody_holds_leaves_errno_as_it_was() {
    let _turn = LIMITED.lock().unwrap();
    let mapping = one_part();
    let region = mapping.region();
    let owner = region.heap().unwrap();
    let sender = region.heap().unwrap();

    // Blocks of this size go home, and a slab of them is one chunk, so the blocks of one chunk
    // fill one of the owner's slabs. The owner also holds blocks of a slab it has not filled, so
    // the full slab is not its only active one and goes back to the region once it empties.
    let layout = Layout::from_size_align(1024, 8).unwrap();
    let mut chunks: BTreeMap<usize, Vec<NonNull<u8>>> = BTreeMap::new();
    for _ in 0..300 {
        let block = owner.alloc(layout).unwrap();
        chunks
            .entry(block.as_ptr().addr() >> 16)
            .or_default()
            .push(block);
    }
    let mut slab = chunks
        .into_values()
        .find(|blocks| blocks.len() == 64)
        .expect("a slab whose every block the test holds");

    // A huge block with a locked page, whose chunks the system refuses to discard.
    let huge = Layout::from_size_align(16 * MIB, 16).unwrap();
    let locked = owner.alloc(huge).unwrap();
    // SAFETY: the page lies in a live block.
    if unsafe { libc::mlock(locked.as_ptr().cast(), 1) } != 0 {
        // A limit on locked memory of zero leaves nothing to lock.
        return;
    }

    // The owner frees two blocks of the slab itself, and the sender opens a message for the
    // owner with a third. A message holds 62 blocks, so the rest of the slab fills it.
    for block in slab.drain(..2) {
        // SAFETY: the block is live with this layout and freed once.
        unsafe { owner.dealloc(block, layout) };
    }
    let first = slab.pop().unwrap();
    // SAFETY: as above.
    unsafe { sender.dealloc(first, layout) };

    // The owner frees the huge block and lets go of its heap, and the huge block's chunks age.
    // SAFETY: as above.
    unsafe { owner.dealloc(locked, huge) };
    drop(owner);
    thread::sleep(Duration::from_millis(50));

    // The last block fills the message, and posting it to a heap that nobody holds reads the
    // heap's mail at once. The slab empties and goes back, which runs the purge.
    let errno = errno_after(|| {
        for block in slab {
            // SAFETY: the block is live with this layout and freed once.
            unsafe { sender.dealloc(block, layout) };
        }
    });
    assert_eq!(errno, libc::EDOM);
}

#[test]
fn a_free_of_a_huge_block_whose_purge_the_system_refuses_leaves_errno_as_it_was() {
    let _turn = LIMITED.lock().unwrap();
    let mapping = one_part();
    let heap = mapping.region().heap().unwrap();
    // Too big for the heap to keep, so each free goes back to the region.
    let layout = Layout::from_size_align(16 * MIB, 16).unwrap();
    let first = heap.alloc(layout).unwrap();
    let second = heap.alloc(layout).unwrap();

    // The system refuses to discard a range with a locked page in it.
    // SAFETY: the page lies in a live block.
    if unsafe { libc::mlock(first.as_ptr().cast(), 1) } != 0 {
        // A limit on locked memory of zero leaves nothing to lock.
        return;
    }
    // SAFETY: the block is live with this layout and freed once.
    unsafe { heap.dealloc(first, layout) };

    // Once the first block's chunks have aged, the next free purges them.
    thread::sleep(Duration::from_millis(50));
    // SAFETY: as above.
    let errno = errno_after(|| unsafe { heap.dealloc(second, layout) });
    assert_eq!(errno, libc::EDOM);
}

#[test]
fn a_limit_on_data_bounds_what_is_committed_and_not_what_is_reserved() {
    let _turn = LIMITED.lock().unwrap();
    // Far more address space than the limit lets the process use.
    let config = Config::new()
        .capacity(Capacity::Fixed(64 << 30))
        .max_heaps(4);
    let mapping = Mapping::new(&config).unwrap();
    let region = mapping.region();
    let heap = region.heap().unwrap();
    let block = Layout::from_size_align(64 * MIB, 16).unwrap();
    let small = Layout::from_size_align(100, 8).unwrap();
    let first = heap.alloc(small).unwrap();

    let before = limit_data(1 << 30);
    assert_eq!(
        region.stats().capacity,
        64 << 30,
        "the limit shrank the region"
    );
    let mut blocks = Vec::new();
    while let Some(block) = heap.alloc(block) {
        blocks.push(block);
        assert!(blocks.len() < 16, "the limit did not bind");
    }
    // The steps grow with the heap, and a step that the limit refuses is tried again at the
    // size of the request, so all but the last few blocks of the limit fit.
    assert!(
        blocks.len() >= 8,
        "{} blocks under a 1 GiB limit",
        blocks.len()
    );
    // Memory that is committed already still serves requests.
    let second = heap.alloc(small).expect("a block from a slab the heap has");
    assert_eq!(region.stats().committed % (4 * MIB), 0);
    assert!(region.stats().committed <= 1 << 30);

    // The limit goes, and the same request fits.
    limit_data(before);
    blocks.push(
        heap.alloc(block)
            .expect("memory after the limit was lifted"),
    );
    // SAFETY: every block is live with its layout and freed once.
    unsafe {
        for memory in blocks {
            heap.dealloc(memory, block);
        }
        heap.dealloc(first, small);
        heap.dealloc(second, small);
    }
}
