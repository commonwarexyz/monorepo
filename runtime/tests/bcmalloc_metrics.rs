//! Allocator metrics exported by a runtime whose process runs on bcmalloc.

#![cfg(all(
    feature = "bcmalloc",
    not(target_arch = "wasm32"),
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

use commonware_allocator::bcmalloc::{Bcmalloc, Capacity, Config};
use commonware_runtime::{Metrics as _, Runner as _, tokio};
use std::hint::black_box;

const CAPACITY: usize = 1 << 30;

/// A whole 2 MiB page, the least that the zone of huge pages gives back, so that a freed block
/// can go back whatever shares the zone with it.
const HUGE_BYTES: usize = 2 << 20;

#[global_allocator]
static GLOBAL: Bcmalloc = Bcmalloc::with_config(Config::new().capacity(Capacity::Fixed(CAPACITY)));

/// Returns the value of a plain (unlabeled) metric line, if present.
fn value(metrics: &str, name: &str) -> Option<u64> {
    metrics
        .lines()
        .find(|line| line.starts_with(&format!("{name} ")))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse().ok())
}

#[test]
fn allocator_metrics_are_exported() {
    let region = Bcmalloc::global().expect("bcmalloc must be the global allocator");
    assert_eq!(region.stats().capacity, CAPACITY);

    // One huge block stays live. Another is freed, and the trim gives its
    // pages back to the operating system.
    let live = black_box(vec![1_u8; HUGE_BYTES]);
    drop(black_box(vec![1_u8; HUGE_BYTES]));
    GLOBAL.flush_thread();
    GLOBAL.trim();

    tokio::Runner::default().start(|context| async move {
        // The collector populates the family when the runtime starts, so the
        // allocations above are already visible.
        let metrics = context.encode();
        let read = |name| value(&metrics, name).unwrap_or_else(|| panic!("{name} missing"));
        assert_eq!(read("runtime_allocator_reserved_bytes"), CAPACITY as u64);
        assert_eq!(read("runtime_allocator_pinned_bytes"), 0);
        assert!(read("runtime_allocator_committed_bytes") > 0);
        assert!(read("runtime_allocator_resident_bytes") >= HUGE_BYTES as u64);
        assert!(read("runtime_allocator_allocated_bytes") >= HUGE_BYTES as u64);
        assert!(read("runtime_allocator_heaps") >= 1);
        assert!(read("runtime_allocator_huge_allocations_total") >= 2);
        assert!(read("runtime_allocator_purged_bytes_total") >= HUGE_BYTES as u64);
        assert!(read("runtime_allocator_purge_passes_total") >= 1);
    });
    drop(live);
}
