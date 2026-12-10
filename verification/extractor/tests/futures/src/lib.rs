//! One module per case of the poll rule. Each has a function f that is the root of its run.
#![allow(dead_code)]

pub mod common;
pub mod neg_dyn_boxed_poll;
pub mod neg_dyn_boxed_unselected;
pub mod neg_dyn_lock_drop;
pub mod neg_embed_vec;
pub mod neg_poll_cx_helper;
pub mod neg_poll_drop_after_pending;
pub mod neg_poll_helper_pending;
pub mod neg_poll_lost_wake;
pub mod neg_poll_ready_then_pending;
pub mod neg_poll_waker;
pub mod neg_poll_waker_clone;
pub mod neg_poll_waker_store;
pub mod neg_poll_will_wake;
pub mod neg_unordered_push;
pub mod pos_dyn_cache;
pub mod pos_dyn_lock;
pub mod pos_dyn_shared;
pub mod pos_embed_items;
pub mod pos_impl_future_ret;
pub mod pos_pin_project;
pub mod pos_poll_drop;
pub mod pos_poll_hung_once;
pub mod pos_poll_pending;
pub mod pos_poll_rule;
pub mod pos_sleep_join;
pub mod pos_sleep_nested;
pub mod pos_unordered_len;
pub mod pos_unordered_poll;
pub mod pos_unordered_handback;
pub mod pos_unordered_second;
pub mod pos_unordered_ready;
pub mod pos_unordered_clear;
pub mod pos_unordered_cancel;
pub mod neg_embed_drops;
pub mod neg_join_hidden;
pub mod neg_hidden_field;
pub mod neg_hidden_generic;
pub mod neg_hidden_vec;
pub mod neg_data_future_join;
pub mod neg_data_future_race;
pub mod neg_data_future_race2;

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use futures::executor::block_on;

    // The values the Lean checks of tests/lean/futures_*.lean state.
    #[test]
    fn values() {
        assert_eq!(block_on(super::pos_poll_rule::f()), (3, 7));
        assert_eq!(block_on(super::pos_pin_project::f()), (3, 7));
        assert_eq!(block_on(super::pos_impl_future_ret::g()), 5);
        assert_eq!(block_on(super::pos_embed_items::f()), 7);
        assert_eq!(block_on(super::pos_unordered_poll::f(vec![1, 2, 3])), 6);
        // The set polls the future pushed first.
        assert_eq!(block_on(super::pos_poll_pending::f(vec![1, 2, 3])), 2);
        let log = AtomicUsize::new(0);
        assert_eq!(block_on(super::pos_poll_drop::f(&log)), 5);
        // The state of the awaited future drops when its await ends, before the local.
        assert_eq!(log.load(Ordering::Relaxed), 21);
    }

    // A set of futures whose generated poll panics (tests/lean/futures_pos_unordered_handback.lean):
    // the polled future drops what it moved (1), the set drops it at once (2), then the frame
    // drops the collector, the future left in the set (34), then its local (9).
    #[test]
    fn unordered_handback() {
        let log = AtomicUsize::new(0);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut fut = Box::pin(super::pos_unordered_handback::f(&log));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let _ = std::future::Future::poll(fut.as_mut(), &mut cx);
        }));
        assert!(r.is_err());
        assert_eq!(log.load(Ordering::Relaxed), 12349);
    }

    // One poll of f, then its drop: whether a panic escaped, and the log.
    fn poll_once_then_drop<F: std::future::Future>(log: &AtomicUsize, fut: F) -> (bool, usize) {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut fut = Box::pin(fut);
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let _ = std::future::Future::poll(fut.as_mut(), &mut cx);
        }));
        (r.is_err(), log.load(Ordering::Relaxed))
    }

    // More sets of futures whose generated poll panics or whose drop panics
    // (tests/lean/futures_pos_unordered_*.lean): the first waits and the second panics (34129);
    // a ready future whose drop panics in the set's Bomb leaks its output (56349: no 8); clear
    // stops at the drop that panics and leaves the empty set (3279); a set dropped while its
    // futures wait stops at the drop that panics (329).
    #[test]
    fn unordered_more() {
        use std::future::pending;
        let log = AtomicUsize::new(0);
        let f = super::pos_unordered_second::f(&log, pending::<()>(), pending::<()>());
        assert_eq!(poll_once_then_drop(&log, f), (true, 34129));
        let log = AtomicUsize::new(0);
        assert_eq!(poll_once_then_drop(&log, super::pos_unordered_ready::f(&log)), (true, 56349));
        let log = AtomicUsize::new(0);
        assert_eq!(poll_once_then_drop(&log, super::pos_unordered_clear::f(&log)), (true, 3279));
        let log = AtomicUsize::new(0);
        let f = super::pos_unordered_cancel::f(&log, pending::<()>(), pending::<()>(), pending::<()>());
        assert_eq!(poll_once_then_drop(&log, f), (true, 329));
    }

    // The collector over futures that never wake the task: its first poll polls each future of
    // the set once and wakes the task as it returns Pending (futures-util's polled == len), its
    // second finds no woken future and wakes nothing, so no executor polls it again
    // (tests/lean/futures_pos_unordered_cancel.lean).
    #[test]
    fn unordered_never_woken() {
        use std::future::{pending, Future};
        use std::sync::Arc;
        use std::task::{Context, Poll, Wake, Waker};
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let log = AtomicUsize::new(0);
        let f = super::pos_unordered_cancel::f(&log, pending::<()>(), pending::<()>(), pending::<()>());
        let mut fut = Box::pin(f);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(count.0.load(Ordering::Relaxed), 1);
        // Its drop would panic (the second future's value): the test ends without it.
        std::mem::forget(fut);
    }

    // The join of two items whose generated poll the second panics (neg_embed_drops, refused):
    // Rust's join drops its futures in order as the polls left them, 1 then 2.
    #[test]
    fn embed_drops_join_order() {
        let log = AtomicUsize::new(0);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (a, b) = (std::future::pending::<u64>(), std::future::pending::<u64>());
            let mut fut = Box::pin(super::neg_embed_drops::f(&log, a, b));
            let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
            let _ = std::future::Future::poll(fut.as_mut(), &mut cx);
        }));
        assert!(r.is_err());
        assert_eq!(log.load(Ordering::Relaxed), 12);
    }

    // HungOnce over a future that never wakes: the first poll is Pending and nothing wakes the
    // task, so no executor polls it again (tests/lean/futures_pos_poll_hung_once.lean).
    #[test]
    fn hung_once_never_woken() {
        use std::future::Future;
        use std::sync::Arc;
        use std::task::{Context, Poll, Wake, Waker};
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let mut fut = Box::pin(super::pos_poll_hung_once::f(std::future::pending::<u64>()));
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
    }

    // HungOnce behind two async fns and in a join: each first poll is Pending and wakes nothing
    // (tests/lean/futures_pos_sleep_*.lean).
    #[test]
    fn sleeps_through_generated_code() {
        use std::future::{pending, Future};
        use std::pin::Pin;
        use std::sync::Arc;
        use std::task::{Context, Poll, Wake, Waker};
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(count.clone());
        let mut cx = Context::from_waker(&waker);
        let futs: Vec<Pin<Box<dyn Future<Output = u64>>>> = vec![
            Box::pin(super::pos_sleep_nested::f(pending::<u64>())),
            Box::pin(super::pos_sleep_join::f(pending::<u64>())),
        ];
        for mut fut in futs {
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        }
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
    }

    // The logs the Lean checks of tests/lean/futures_pos_dyn_*.lean state. A Noisy appends its
    // id to the decimal log when the body of its stored future ends, or when the stored future
    // is dropped unpolled.
    #[test]
    fn stored_futures() {
        use super::{pos_dyn_cache as cache, pos_dyn_lock as lock, pos_dyn_shared as shared};
        use parking_lot::Mutex;
        let load = |log: &AtomicUsize| log.load(Ordering::Relaxed);

        // A stored future replaced unpolled drops its capture, and one taken out and awaited
        // later runs its body.
        let log = AtomicUsize::new(0);
        let slot = Mutex::new(None);
        lock::store(&slot, &log, 1, 10);
        lock::store(&slot, &log, 2, 20);
        assert_eq!(load(&log), 1);
        assert_eq!(block_on(lock::f(&slot)), 22);
        assert_eq!(load(&log), 12);
        lock::store(&slot, &log, 3, 1);
        lock::store_pinned(&slot, &log, 4, 5);
        assert_eq!(load(&log), 123);
        assert_eq!(block_on(lock::f(&slot)), 14);
        assert_eq!(block_on(lock::f(&slot)), 0);
        assert_eq!(load(&log), 1234);

        // Two awaiters: the first runs the shared future, the second gets its stored output.
        let log = AtomicUsize::new(0);
        let stage = Mutex::new(shared::idle(&log, 3, 4));
        assert_eq!(block_on(shared::f(&stage)), (11, 11));
        assert_eq!(load(&log), 3);
        assert!(matches!(*stage.lock(), shared::Stage::Done(11)));

        // A cache of in-flight fetches: a waiter cancelled before its first poll leaves, the
        // other runs the fetch, and the last waiter of an unrun fetch drops it.
        let log = AtomicUsize::new(0);
        let slot = || cache::Slot { fetch: None, waiters: 0, value: None };
        let slots = Mutex::new(vec![slot(), slot()]);
        assert_eq!(block_on(cache::f(&slots, &log)), 101);
        assert_eq!(load(&log), 13);
        let slots = slots.lock();
        assert!(slots[0].fetch.is_none() && slots[0].waiters == 0 && slots[0].value == Some(101));
        assert!(slots[1].fetch.is_none() && slots[1].waiters == 0 && slots[1].value.is_none());
    }
}
