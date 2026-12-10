//! Forks a program whose other thread is giving memory back, and uses the allocator in the child.
//! The fork is of the whole test process, so this is a test binary of its own.

#![cfg(all(
    feature = "bcmalloc",
    unix,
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

use commonware_allocator::bcmalloc::{Bcmalloc, Capacity, Commit, Config};
use core::ptr::NonNull;
use std::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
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

/// Allocators that nothing uses before a fork handler of the program does, one for each time
/// such a handler runs: before the fork, after it in the parent and after it in the child.
static LATE: [Bcmalloc; 3] = [const {
    Bcmalloc::with_config(
        Config::new()
            .capacity(Capacity::Fixed(64 * MIB))
            .max_heaps(4),
    )
}; 3];

/// How far the first run of each handler of the program in this process has come: not begun,
/// under way or done. And how many blocks it got from the allocator it was first to use.
static FIRST: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];
static GOT: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];

/// Makes the first allocation of the allocator of a handler, the first time the handler runs
/// in a process. The other tests of this file fork too, and when they share a process with
/// this one their forks run the handlers as well, two at once on some systems, so a handler
/// that is not the first waits for the first to be done.
fn first_use(which: usize) {
    if FIRST[which]
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Acquire)
        .is_ok()
    {
        let block = LATE[which].malloc(64);
        GOT[which].fetch_add(usize::from(!block.is_null()), Ordering::Relaxed);
        FIRST[which].store(2, Ordering::Release);
    }
    while FIRST[which].load(Ordering::Acquire) != 2 {
        thread::yield_now();
    }
}

extern "C" fn before() {
    first_use(0);
}

extern "C" fn in_parent() {
    first_use(1);
}

extern "C" fn in_child() {
    first_use(2);
}

#[test]
fn a_fork_handler_of_the_program_can_be_the_first_to_allocate() {
    // SAFETY: the handlers are plain functions that only call the allocator.
    let registered = unsafe { libc::pthread_atfork(Some(before), Some(in_parent), Some(in_child)) };
    assert_eq!(registered, 0);
    // SAFETY: the child calls only the allocator and the system, and leaves with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "the system refused to fork");
    if pid == 0 {
        // The child has what the handler before the fork got and what its own handler got.
        let got = GOT[0].load(Ordering::Relaxed) == 1 && GOT[2].load(Ordering::Relaxed) == 1;
        let more = !LATE[0].malloc(MIB).is_null() && !LATE[2].malloc(MIB).is_null();
        // SAFETY: _exit has no preconditions.
        unsafe { libc::_exit(i32::from(!(got && more))) };
    }
    let mut status = 0;
    // SAFETY: the status is valid for the call, and the child is ours.
    unsafe { libc::waitpid(pid, &raw mut status, 0) };
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "the child could not use what its fork handlers allocated: wait status {status}"
    );
    assert_eq!(GOT[0].load(Ordering::Relaxed), 1);
    assert_eq!(GOT[1].load(Ordering::Relaxed), 1);
    assert_eq!(
        FIRST[2].load(Ordering::Relaxed),
        0,
        "the handler of the child ran in the parent"
    );
}

/// Allocators whose regions are created one after another while two threads fork.
static POOL: [Bcmalloc; 48] = [const {
    Bcmalloc::with_config(
        Config::new()
            .capacity(Capacity::Fixed(16 * MIB))
            .max_heaps(2),
    )
}; 48];

/// What the child of a fork does with every allocator of [`POOL`] that had a region at the
/// fork, as an exit status: zero if each of them can run a purge pass to its end.
fn pool_child() -> i32 {
    for allocator in &POOL {
        if allocator.stats().is_none() {
            continue;
        }
        allocator.trim();
        let mut left = 200;
        // A pass cannot start while the purge lock is held, which maintenance reports by
        // asking to be called again, and a lock that a thread of the parent held stays held.
        while allocator.maintain() {
            if left == 0 {
                return 3;
            }
            left -= 1;
            // SAFETY: usleep has no preconditions.
            unsafe { libc::usleep(5_000) };
        }
    }
    0
}

#[test]
fn forks_by_two_threads_at_once_leave_no_purge_lock_behind() {
    static DONE: AtomicBool = AtomicBool::new(false);
    // A thread that brings the regions into being one by one and keeps the newest busy giving
    // memory back, so that forks land while a region is published and while a pass runs in it.
    let maker = thread::spawn(|| {
        for allocator in POOL.iter().cycle() {
            if DONE.load(Ordering::Relaxed) {
                break;
            }
            for _ in 0..8 {
                let blocks: Vec<_> = (0..8).map(|_| allocator.malloc(256 << 10)).collect();
                for &block in &blocks {
                    // SAFETY: the block holds 256 KiB, is live and is freed once.
                    unsafe {
                        for page in (0..256 << 10).step_by(4096) {
                            block.add(page).write(1);
                        }
                        allocator.free_unsized(NonNull::new(block).unwrap());
                    }
                }
                allocator.flush_thread();
                allocator.trim();
            }
        }
    });
    let forkers: Vec<_> = (0..2)
        .map(|_| {
            thread::spawn(|| {
                for round in 0..100 {
                    // SAFETY: the child calls only the allocator and the system, and leaves
                    // with _exit.
                    let pid = unsafe { libc::fork() };
                    assert!(pid >= 0, "the system refused to fork");
                    if pid == 0 {
                        // SAFETY: _exit has no preconditions.
                        unsafe { libc::_exit(pool_child()) };
                    }
                    let mut status = 0;
                    // SAFETY: the status is valid for the call, and the child is ours.
                    unsafe { libc::waitpid(pid, &raw mut status, 0) };
                    if !(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0) {
                        return Some((round, status));
                    }
                }
                None
            })
        })
        .collect();
    let failures: Vec<_> = forkers
        .into_iter()
        .filter_map(|forker| forker.join().unwrap())
        .collect();
    DONE.store(true, Ordering::Relaxed);
    maker.join().unwrap();
    assert!(
        failures.is_empty(),
        "children that inherited a purge lock, as (fork, wait status): {failures:?}"
    );
}

/// An allocator that backs its region up front, which takes its first user a while.
static BACKED: Bcmalloc = Bcmalloc::with_config(
    Config::new()
        .capacity(Capacity::Fixed(256 * MIB))
        .max_heaps(4)
        .commit(Commit::Populate),
);

/// Whether the handler below allocates.
static EARLY: AtomicBool = AtomicBool::new(false);

/// A fork handler that is registered before the allocator's own, and so runs after it before a
/// fork, between the allocator's handlers.
extern "C" fn early_before() {
    if EARLY.load(Ordering::Acquire) {
        assert!(!BACKED.malloc(64).is_null());
    }
}

extern "C" fn register_early() {
    // SAFETY: the handler is a plain function that only calls the allocator.
    unsafe { libc::pthread_atfork(Some(early_before), None, None) };
}

// The loader runs this before the function that registers the allocator's handlers: on Linux
// the number puts it first, and Apple's linker keeps the order of the files it is given, of
// which the test's own comes first. A test whose handler ran too late would pass for nothing,
// which is what it did not do before the change.
#[cfg(not(target_vendor = "apple"))]
#[used]
#[unsafe(link_section = ".init_array.00101")]
static REGISTER_EARLY: extern "C" fn() = register_early;

#[cfg(target_vendor = "apple")]
core::arch::global_asm!(
    ".section __DATA,__mod_init_func,mod_init_funcs",
    ".p2align 3",
    ".quad {register}",
    ".text",
    register = sym register_early,
);

#[test]
fn a_fork_whose_early_handler_allocates_gets_past_a_region_that_is_being_backed() {
    use std::sync::mpsc;
    EARLY.store(true, Ordering::Release);
    // The thread that forks is there before the backing begins. Starting a thread maps its
    // stack, which on Linux waits for a thread that is backing memory.
    let (go, may_go) = mpsc::channel();
    let (done, is_done) = mpsc::channel();
    thread::spawn(move || {
        may_go.recv().unwrap();
        // SAFETY: the child leaves at once with _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "the system refused to fork");
        if pid == 0 {
            // SAFETY: _exit has no preconditions.
            unsafe { libc::_exit(0) };
        }
        let mut status = 0;
        // SAFETY: the status is valid for the call, and the child is ours.
        unsafe { libc::waitpid(pid, &raw mut status, 0) };
        done.send(status).unwrap();
    });
    // The first user of the allocator backs 256 MiB, and the fork comes while it does.
    let backer = thread::spawn(|| assert!(!BACKED.malloc(64).is_null()));
    thread::sleep(Duration::from_millis(5));
    go.send(()).unwrap();
    let status = is_done
        .recv_timeout(Duration::from_secs(20))
        .expect("the fork waited for the region, and the region for the fork");
    EARLY.store(false, Ordering::Release);
    backer.join().unwrap();
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
}
