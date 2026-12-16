//! Utility functions for interacting with any runtime.

use commonware_utils::sync::{Condvar, Mutex};
use futures::{FutureExt as _, task::ArcWake};
use std::{
    any::Any,
    future::Future,
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll, Waker},
};

commonware_macros::stability_mod!(BETA, pub mod buffer);
pub(crate) mod abort;
pub(crate) mod panics;
pub(crate) use panics::wake_all;
pub mod signal;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod thread;

mod handle;
#[commonware_macros::stability(ALPHA)]
pub(crate) use handle::Panicked;
pub use handle::{AbortOnDrop, Handle};
pub(crate) use handle::{Aborter, FactoryGuard, MetricHandle, Panicker};

mod cell;
pub use cell::Cell as ContextCell;

pub(crate) mod supervision;

/// The execution mode of a task.
#[derive(Copy, Clone, Debug)]
pub enum Execution {
    /// Task runs on a dedicated thread.
    Dedicated,
    /// Task runs on the shared executor. `true` marks short blocking work that should
    /// use the runtime's blocking-friendly pool.
    Shared(bool),
}

impl Default for Execution {
    fn default() -> Self {
        Self::Shared(false)
    }
}

/// Check for a result once without waiting. See [`poll_once_with`] for scheduling details.
///
/// This consumes the future and uses a no-op waker. If you pass a mutable
/// reference, poll again with the task's waker before relying on a wakeup.
pub fn poll_once<F: Future>(future: F) -> Option<F::Output> {
    match poll_once_with(pin!(future), &mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// Poll once with the caller's waker, ignoring Tokio's cooperative task budget.
///
/// A channel-backed [`Handle`] can yield with a result waiting if the task has
/// spent its budget. Outside Tokio this is an ordinary poll.
///
/// Use only for bounded completion checks. A composite future can still return
/// [`Poll::Pending`] without polling every child, even if one has failed.
pub fn poll_once_with<F: Future + ?Sized>(
    future: Pin<&mut F>,
    cx: &mut Context<'_>,
) -> Poll<F::Output> {
    tokio::task::unconstrained(future).poll_unpin(cx)
}

/// Yield control back to the runtime.
pub async fn reschedule() {
    struct Reschedule {
        yielded: bool,
    }

    impl Future for Reschedule {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.yielded {
                Poll::Ready(())
            } else {
                self.yielded = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    Reschedule { yielded: false }.await
}

pub(crate) fn extract_panic_message(err: &(dyn Any + Send)) -> String {
    err.downcast_ref::<&str>().map_or_else(
        || {
            err.downcast_ref::<String>()
                .map_or_else(|| format!("{err:?}"), |s| s.clone())
        },
        |s| s.to_string(),
    )
}

/// Synchronization primitive that enables a thread to block until a waker delivers a signal.
pub struct Blocker {
    /// Tracks whether a wake-up signal has been delivered (even if wait has not started yet).
    state: Mutex<bool>,
    /// Condvar used to park and resume the thread when the signal flips to true.
    cv: Condvar,
}

impl Blocker {
    /// Create a new [Blocker].
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(false),
            cv: Condvar::new(),
        })
    }

    /// Block the current thread until a waker delivers a signal.
    pub fn wait(&self) {
        // Use a loop to tolerate spurious wake-ups and only proceed once a real signal arrives.
        let mut signaled = self.state.lock();
        while !*signaled {
            self.cv.wait(&mut signaled);
        }

        // Reset the flag so subsequent waits park again until the next wake signal.
        *signaled = false;
    }
}

impl ArcWake for Blocker {
    fn wake_by_ref(arc_self: &Arc<Self>) {
        // Mark as signaled (and release lock before notifying).
        {
            let mut signaled = arc_self.state.lock();
            *signaled = true;
        }

        // Notify a single waiter so the blocked thread re-checks the flag.
        arc_self.cv.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mocks::with_last_budget_unit;
    use commonware_utils::channel::oneshot;
    use futures::task::waker;
    use std::{
        panic::{AssertUnwindSafe, catch_unwind, panic_any},
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    #[test]
    fn poll_once_without_a_runtime_or_remaining_budget() {
        // A pending check outside a runtime leaves the receiver usable.
        let (send, mut receive) = oneshot::channel();
        assert!(poll_once(&mut receive).is_none());
        send.send(42).unwrap();

        // Even after spending the last permit, the same receiver can report its value.
        with_last_budget_unit(async {
            tokio::task::coop::consume_budget().await;
            assert_eq!(poll_once(receive), Some(Ok(42)));
        });
    }

    #[test]
    fn test_wake_all_preserves_first_panic_through_cleanup() {
        struct Payload(Arc<AtomicBool>);

        impl Drop for Payload {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
                panic!("secondary panic payload dropped");
            }
        }

        struct Fail(Option<Arc<AtomicBool>>);

        impl ArcWake for Fail {
            fn wake_by_ref(this: &Arc<Self>) {
                if let Some(flag) = &this.0 {
                    panic_any(Payload(flag.clone()));
                }
                panic!("first callback failed");
            }
        }

        // Even a payload that panics on drop must release its owners.
        let dropped = Arc::new(AtomicBool::new(false));
        let last = Blocker::new();
        let callbacks = [
            waker(Arc::new(Fail(None))),
            waker(Arc::new(Fail(Some(dropped.clone())))),
            waker(last.clone()),
        ];
        let result = catch_unwind(AssertUnwindSafe(|| wake_all(callbacks)));

        // Only the original failure reaches the caller, after the final wake.
        assert!(*last.state.lock());
        assert!(dropped.load(Ordering::Relaxed));
        assert_eq!(
            result.unwrap_err().downcast_ref::<&str>(),
            Some(&"first callback failed")
        );
    }

    #[test]
    fn test_blocker_waits_until_wake() {
        let blocker = Blocker::new();
        let started = Arc::new(AtomicBool::new(false));
        let completed = Arc::new(AtomicBool::new(false));

        let thread_blocker = blocker.clone();
        let thread_started = started.clone();
        let thread_completed = completed.clone();
        let handle = std::thread::spawn(move || {
            thread_started.store(true, Ordering::SeqCst);
            thread_blocker.wait();
            thread_completed.store(true, Ordering::SeqCst);
        });

        while !started.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }

        assert!(!completed.load(Ordering::SeqCst));
        waker(blocker).wake();
        handle.join().unwrap();
        assert!(completed.load(Ordering::SeqCst));
    }

    #[test]
    fn test_blocker_handles_pre_wake() {
        let blocker = Blocker::new();
        waker(blocker.clone()).wake();

        let completed = Arc::new(AtomicBool::new(false));
        let thread_blocker = blocker;
        let thread_completed = completed.clone();
        std::thread::spawn(move || {
            thread_blocker.wait();
            thread_completed.store(true, Ordering::SeqCst);
        })
        .join()
        .unwrap();

        assert!(completed.load(Ordering::SeqCst));
    }

    #[test]
    fn test_blocker_reusable_across_signals() {
        let blocker = Blocker::new();
        let completed = Arc::new(AtomicUsize::new(0));

        let thread_blocker = blocker.clone();
        let thread_completed = completed.clone();
        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                thread_blocker.wait();
                thread_completed.fetch_add(1, Ordering::SeqCst);
            }
        });

        for expected in 1..=2 {
            waker(blocker.clone()).wake();
            while completed.load(Ordering::SeqCst) < expected {
                std::thread::yield_now();
            }
        }

        handle.join().unwrap();
        assert_eq!(completed.load(Ordering::SeqCst), 2);
    }
}
