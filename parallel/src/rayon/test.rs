use super::{
    ThreadPoolBuildError, ThreadPoolBuilder, join,
    latch::{AsCoreLatch, OnceLatch},
    placement_width,
    sleep::{ROUNDS_UNTIL_SLEEPY, Sleep},
};
use commonware_utils::NZUsize;
use std::{
    panic,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
        mpsc::channel,
    },
    time::Duration,
};

#[test]
fn one_searcher_cannot_hide_a_sleeping_worker() {
    // A worker can take work while its peer is busy.
    let group = Sleep::new(2);
    assert!(!group.workers_ready());
    let _first = group.start_looking(0);
    assert!(group.workers_ready());
    let mut second = group.start_looking(1);
    assert!(group.workers_ready());

    // Skip the yields and let the second worker announce that it may sleep.
    let latch = OnceLatch::new();
    second.rounds = ROUNDS_UNTIL_SLEEPY;
    group.no_work_found(&mut second, latch.as_core_latch(), || unreachable!());

    // The final queue check happens after the worker registers as asleep.
    let mut checked = false;
    group.no_work_found(&mut second, latch.as_core_latch(), || {
        assert_eq!(group.sleeping_threads(), 1);
        assert!(!group.workers_ready());
        checked = true;
        true
    });
    assert!(checked);
    assert!(group.workers_ready());
}

#[test]
fn worker_thread_index() {
    let pool = ThreadPoolBuilder::new(NZUsize!(22)).build().unwrap();
    assert_eq!(pool.current_num_threads(), 22);
    assert_eq!(pool.current_thread_index(), None);
    let index = pool.install(|| pool.current_thread_index().unwrap());
    assert!(index < 22);
}

#[test]
fn start_callback_called() {
    let n_threads = 16;
    let n_called = Arc::new(AtomicUsize::new(0));
    // Wait for all the threads in the pool plus the one running tests.
    let barrier = Arc::new(Barrier::new(n_threads + 1));

    let b = Arc::clone(&barrier);
    let nc = Arc::clone(&n_called);
    let start_handler = move |_| {
        nc.fetch_add(1, Ordering::SeqCst);
        b.wait();
    };

    let conf = ThreadPoolBuilder::new(NZUsize!(n_threads)).start_handler(start_handler);
    let _ = conf.build().unwrap();

    // Wait for all the threads to have been scheduled to run.
    barrier.wait();

    // The handler must have been called on every started thread.
    assert_eq!(n_called.load(Ordering::SeqCst), n_threads);
}

#[test]
fn check_config_build() {
    let pool = ThreadPoolBuilder::new(NZUsize!(22)).build().unwrap();
    assert_eq!(pool.current_num_threads(), 22);
}

/// Helper used by check_error_send_sync to ensure ThreadPoolBuildError is Send + Sync
const fn _send_sync<T: Send + Sync>() {}

#[test]
fn check_error_send_sync() {
    _send_sync::<ThreadPoolBuildError>();
}

/// Without a global pool to fall back on, the operations that run on the caller's pool refuse a
/// caller outside every pool.
#[test]
fn pool_operations_require_a_worker() {
    let operations: [fn(); 2] = [
        || {
            let _ = join(|| (), || ());
        },
        || {
            let _ = placement_width();
        },
    ];
    for operation in operations {
        let payload = panic::catch_unwind(operation).unwrap_err();
        let message = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied());
        assert_eq!(
            message,
            Some("the calling thread must be a worker of a thread pool")
        );
    }
}

/// A thread that is a worker of one pool cannot be taken over by another.
#[test]
fn use_current_thread_rejects_a_worker() {
    let first = ThreadPoolBuilder::new(NZUsize!(1))
        .use_current_thread()
        .build()
        .unwrap();
    assert_eq!(first.current_thread_index(), Some(0));
    let second = ThreadPoolBuilder::new(NZUsize!(1))
        .use_current_thread()
        .build();
    assert!(second.is_err());
}

/// A pool whose workers never started holds queued jobs until a taken-over thread yields to it.
#[test]
fn unstarted_workers_run_nothing_until_the_current_thread_yields() {
    let pool = ThreadPoolBuilder::new(NZUsize!(2))
        .use_current_thread()
        .unstarted_workers()
        .build()
        .unwrap();
    let (tx, rx) = channel();
    pool.spawn(move || tx.send(22).unwrap());
    assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
    assert_eq!(pool.yield_now(), Some(super::Yield::Executed));
    assert_eq!(rx.try_recv(), Ok(22));
    assert_eq!(pool.yield_now(), Some(super::Yield::Idle));
}
