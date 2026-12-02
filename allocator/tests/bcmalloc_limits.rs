//! Runs bcmalloc under limits that the operating system puts on a process. Limits are set for the
//! whole process, so this is a test binary of its own with one test.

#![cfg(all(
    feature = "bcmalloc",
    target_os = "linux",
    not(feature = "loom"),
    not(miri)
))]

use commonware_allocator::bcmalloc::{Config, Mapping};
use core::alloc::Layout;

const MIB: usize = 1 << 20;

/// Sets the soft limit on the size of the process's data, which counts every private writable
/// mapping, and returns the limit it had.
fn limit_data(bytes: libc::rlim_t) -> libc::rlim_t {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the pointers are valid for the calls.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_DATA, &raw mut limit), 0);
        let before = limit.rlim_cur;
        limit.rlim_cur = bytes.min(limit.rlim_max);
        assert_eq!(libc::setrlimit(libc::RLIMIT_DATA, &raw const limit), 0);
        before
    }
}

#[test]
fn a_limit_on_data_bounds_what_is_committed_and_not_what_is_reserved() {
    // Far more address space than the limit lets the process use.
    let mapping = Mapping::new(&Config::new().capacity(64 << 30).max_heaps(4)).unwrap();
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
