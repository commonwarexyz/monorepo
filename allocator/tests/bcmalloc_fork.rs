//! Forks a program whose other thread is giving memory back, and uses the allocator in the child.
//! The fork is of the whole test process, so this is a test binary of its own.

#![cfg(all(feature = "bcmalloc", unix, not(feature = "loom"), not(miri)))]

use commonware_allocator::bcmalloc::{Bcmalloc, Capacity, Config};
use core::ptr::NonNull;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const MIB: usize = 1 << 20;

static ALLOCATOR: Bcmalloc = Bcmalloc::with_config(
    Config::new()
        .capacity(Capacity::Fixed(64 * MIB))
        .max_heaps(4),
);

/// What the child of a fork does with the allocator, as an exit status: zero if it could fill
/// the region until a request failed, give everything back and see the purge pass finish.
///
/// The child has one thread and shares the test harness's state with nobody, so it only calls
/// the allocator and the system.
fn child() -> i32 {
    let mut blocks = [core::ptr::null_mut::<u8>(); 128];
    let mut held = 0;
    // The region has room for fewer blocks than this, so a request fails. A claim that fails
    // waits for a purge pass that holds chunks, and the pass of the parent's thread is not here.
    while held < blocks.len() {
        let block = ALLOCATOR.malloc(MIB);
        if block.is_null() {
            break;
        }
        blocks[held] = block;
        held += 1;
    }
    if held == 0 || held == blocks.len() {
        return 2;
    }
    for &block in &blocks[..held] {
        // SAFETY: the block is live and freed once.
        unsafe { ALLOCATOR.free_unsized(NonNull::new_unchecked(block)) };
    }
    ALLOCATOR.flush_thread();
    ALLOCATOR.trim();
    // A pass runs here and finds nothing left, unless the purge lock went with the parent.
    for _ in 0..300 {
        if !ALLOCATOR.maintain() {
            return 0;
        }
        // SAFETY: usleep has no preconditions.
        unsafe { libc::usleep(10_000) };
    }
    3
}

#[test]
fn the_child_of_a_fork_made_during_a_purge_pass_purges_and_allocates() {
    static DONE: AtomicBool = AtomicBool::new(false);
    assert!(!ALLOCATOR.malloc(100).is_null());
    // A thread that spends much of its time giving memory back: it dirties 8 MiB, frees it and
    // trims. A fork lands in one of its passes a few times in a hundred.
    let purger = thread::spawn(|| {
        while !DONE.load(Ordering::Relaxed) {
            let blocks: Vec<_> = (0..32).map(|_| ALLOCATOR.malloc(256 << 10)).collect();
            for &block in &blocks {
                // SAFETY: the block holds 256 KiB, is live and is freed once.
                unsafe {
                    for page in (0..256 << 10).step_by(4096) {
                        block.add(page).write(1);
                    }
                    ALLOCATOR.free_unsized(NonNull::new(block).unwrap());
                }
            }
            ALLOCATOR.flush_thread();
            ALLOCATOR.trim();
        }
    });
    let mut failures = Vec::new();
    for round in 0..300 {
        thread::sleep(Duration::from_micros(37 * (round % 16)));
        // SAFETY: the child calls only the allocator and the system, and leaves with _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "the system refused to fork");
        if pid == 0 {
            // SAFETY: _exit has no preconditions.
            unsafe { libc::_exit(child()) };
        }
        // A child that hangs is killed, so that a regression fails instead of hanging.
        let (start, mut status) = (Instant::now(), 0);
        // SAFETY: the status is valid for the call, and the child is ours.
        while unsafe { libc::waitpid(pid, &raw mut status, libc::WNOHANG) } == 0 {
            if start.elapsed() > Duration::from_secs(10) {
                // SAFETY: as above.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, &raw mut status, 0);
                }
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        if !(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0) {
            failures.push((round, status));
            break;
        }
    }
    DONE.store(true, Ordering::Relaxed);
    purger.join().unwrap();
    assert!(
        failures.is_empty(),
        "children that could not use the allocator, as (fork, wait status): {failures:?}"
    );
}
