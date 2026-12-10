//! One module per case of tests/run.sh. Each has a function f that is the root of its run.
#![allow(dead_code)]

pub mod common;
pub mod neg_bufmut_slice;
pub mod neg_chunk_mut_generic;
pub mod neg_chunk_mut_value;
pub mod neg_knot_generic;
pub mod neg_knot_two;
pub mod neg_put_chain;
pub mod neg_put_ref;
pub mod neg_lock_cell;
pub mod neg_lock_default_cell;
pub mod neg_lock_raw;
pub mod neg_oneshot_cell;
pub mod neg_rwlock_cell;
pub mod neg_select_borrow;
pub mod neg_select_hidden;
pub mod neg_select_pattern;
pub mod neg_select_tokio;
pub mod neg_await_receiver;
pub mod pos_put_take;
pub mod pos_put_take2;
pub mod pos_put_recurse;
pub mod neg_table_align;
pub mod pos_glue_nested_panics;
pub mod pos_glue_panics;
pub mod pos_glue_wired_panics;
pub mod pos_select;
pub mod pos_select_drops3;
pub mod pos_select_drops4;
pub mod pos_select_handback;
pub mod pos_select_attack;
pub mod pos_select_loser;
pub mod pos_table_size;
pub mod pos_std_default_pair;
pub mod neg_std_default_triple;
pub mod pos_std_len;
pub mod pos_std_step_sum;
pub mod pos_std_try_from;
pub mod pos_std_flat_map;
pub mod pos_std_flat_map_map;
pub mod neg_std_flat_map_vec;
pub mod neg_std_flat_map_once;
pub mod neg_std_flat_map_param;
pub mod pos_std_range_u32;
pub mod neg_std_skip_hint;
pub mod neg_dep_unwrap_or;
pub mod neg_dep_option_xor;
pub mod neg_dep_slice_inclusive;
pub mod neg_dep_bound_inclusive;
pub mod neg_dep_vec_from_slice;
pub mod neg_dep_option_lt;
pub mod neg_std_flat_map_impl;
pub mod rr_mutex;
pub mod pos_fnptr_lock;
pub mod pos_residency;

// The logs the Lean checks of tests/lean/select_*.lean state. A run that aborts runs in a child
// process: the panic hook prints the log at each panic, and the last line before the abort is
// the log at the abort.
#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::Pin;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Poll, Waker};
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    static LOG: AtomicUsize = AtomicUsize::new(0);

    /// Pending at its first poll, after a wake, and ready at the next.
    struct PendingOnce(bool);

    impl Future for PendingOnce {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.0 {
                return Poll::Ready(());
            }
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    /// Polls fut once, which must be pending, and drops it.
    fn poll_once_then_drop<F: Future>(fut: F) {
        let mut fut = Box::pin(fut);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        drop(fut);
    }

    /// Runs the child test of case in a child process, which must abort, and returns the log
    /// at the abort.
    fn log_at_abort(case: &str) -> usize {
        let test = format!("tests::child_{case}");
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test, "--nocapture", "--include-ignored", "--test-threads=1"])
            .env("SELECT_CASES_CHILD", case)
            .output()
            .unwrap();
        assert_eq!(out.status.signal(), Some(6), "the child of {case} did not abort: {out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        let last = err.lines().filter_map(|l| l.strip_prefix("log ")).last();
        last.expect("the child printed no log").parse().unwrap()
    }

    /// The child side: prints the log at each panic, then runs the case.
    fn child(case: &str, run: impl FnOnce()) {
        if std::env::var("SELECT_CASES_CHILD").as_deref() != Ok(case) {
            return;
        }
        std::panic::set_hook(Box::new(|_| eprintln!("log {}", LOG.load(Ordering::Relaxed))));
        run();
    }

    #[test]
    #[ignore = "runs in the child process of drops3_aborts_before_branch_3"]
    fn child_drops3() {
        child("drops3", || {
            let (a, b, c) = (PendingOnce(false), PendingOnce(false), PendingOnce(false));
            poll_once_then_drop(super::pos_select_drops3::f(&LOG, a, b, c));
        });
    }

    #[test]
    #[ignore = "runs in the child process of attack_n_aborts"]
    fn child_attack_n() {
        child("attack_n", || {
            let mut fut = Box::pin(super::pos_select_attack::n(&LOG, PendingOnce(false)));
            let mut cx = Context::from_waker(Waker::noop());
            let _ = fut.as_mut().poll(&mut cx);
        });
    }

    #[test]
    #[ignore = "runs in the child process of attack_m_aborts"]
    fn child_attack_m() {
        child("attack_m", || {
            let mut fut = Box::pin(super::pos_select_attack::m(&LOG, PendingOnce(false)));
            let mut cx = Context::from_waker(Waker::noop());
            let _ = fut.as_mut().poll(&mut cx);
        });
    }

    #[test]
    #[ignore = "runs in the child process of drops4_aborts_before_branch_4"]
    fn child_drops4() {
        child("drops4", || {
            let (a, b) = (PendingOnce(false), PendingOnce(false));
            let (c, d) = (PendingOnce(false), PendingOnce(false));
            poll_once_then_drop(super::pos_select_drops4::f(&LOG, a, b, c, d));
        });
    }

    // Branch 1 is pending, the generated poll of branch 2 moves a field out and panics: the poll
    // drops what it moved (1), the frame drops the tuple as the polls left it, branch 1 (3) and
    // the state of branch 2 (2), then its local (9).
    #[test]
    fn handback_drops_the_tuple_as_left() {
        let log = AtomicUsize::new(0);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut fut = Box::pin(super::pos_select_handback::f(&log, PendingOnce(false)));
            let mut cx = Context::from_waker(Waker::noop());
            let _ = fut.as_mut().poll(&mut cx);
        }));
        assert!(r.is_err());
        assert_eq!(log.load(Ordering::Relaxed), 1329);
    }

    // The first branch wins at its first poll: the select drops its tuple after its await, the
    // unpolled second branch with the value it holds (3), and the frame drops its local at its
    // end (9).
    #[test]
    fn handback_winner_drops_the_tuple_once() {
        let log = AtomicUsize::new(0);
        let mut fut = Box::pin(super::pos_select_handback::g(&log, PendingOnce(false)));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(5));
        drop(fut);
        assert_eq!(log.load(Ordering::Relaxed), 39);
    }

    // Both branches wait. Dropped while it waits in the select, the frame drops the tuple as the
    // polls left it (3, 4), then its local (9).
    #[test]
    fn handback_cancel_drops_the_tuple_then_the_frame() {
        let log = AtomicUsize::new(0);
        poll_once_then_drop(super::pos_select_handback::h(&log, PendingOnce(false), PendingOnce(false)));
        assert_eq!(log.load(Ordering::Relaxed), 349);
    }

    // Three branches, the middle one panics after it moved a field out (1): the tuple drops as
    // left (3, 2, 5), then the local (9).
    #[test]
    fn handback_middle_branch_panics() {
        let log = AtomicUsize::new(0);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut fut = Box::pin(super::pos_select_handback::k(&log, PendingOnce(false), PendingOnce(false)));
            let mut cx = Context::from_waker(Waker::noop());
            let _ = fut.as_mut().poll(&mut cx);
        }));
        assert!(r.is_err());
        assert_eq!(log.load(Ordering::Relaxed), 13259);
    }

    // The generated branch wins, its poll drops what it moved (1): the tuple drops after the
    // await, the pending branch (3) and the winner as left (2), then the local (9).
    #[test]
    fn handback_generated_branch_wins() {
        let log = AtomicUsize::new(0);
        let mut fut = Box::pin(super::pos_select_handback::m(&log, PendingOnce(false)));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(1));
        drop(fut);
        assert_eq!(log.load(Ordering::Relaxed), 1329);
    }

    /// Awaits fut to its end with a waker that does nothing: whether a panic escaped, and the log.
    fn run_to_end<F: Future>(log: &AtomicUsize, fut: F) -> (bool, usize) {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut fut = Box::pin(fut);
            let mut cx = Context::from_waker(Waker::noop());
            while fut.as_mut().poll(&mut cx).is_pending() {}
        }));
        (r.is_err(), log.load(Ordering::Relaxed))
    }

    // The attacks of pos_select_attack: a handler that panics after the tuple dropped (39), a
    // branch drop that panics while the later branches still drop (349), a select in a loop
    // (569), a select inside a branch (569), and a drop that panics while a branch's panic
    // unwinds and lets the later branch drop (abort at 132).
    #[test]
    fn attack_logs() {
        use super::pos_select_attack as a;
        let log = AtomicUsize::new(0);
        assert_eq!(run_to_end(&log, a::f(&log, PendingOnce(false))), (true, 39));
        let log = AtomicUsize::new(0);
        assert_eq!(run_to_end(&log, a::g(&log, PendingOnce(false), PendingOnce(false))), (true, 349));
        let log = AtomicUsize::new(0);
        assert_eq!(run_to_end(&log, a::h(&log)), (true, 569));
        let log = AtomicUsize::new(0);
        assert_eq!(run_to_end(&log, a::k(&log, PendingOnce(false), PendingOnce(false))), (true, 569));
    }

    #[test]
    fn attack_m_aborts() {
        assert_eq!(log_at_abort("attack_m"), 132);
    }

    // A value whose drop panics while a panic unwinds drops its own later parts, then the
    // process aborts: the pair logs 3 and 4, each drop panics, abort at 134. The model aborts at
    // 132 (tests/lean/select_pos_select_attack.lean): its drop glue of the pair stops at a.
    #[test]
    fn attack_n_aborts() {
        assert_eq!(log_at_abort("attack_n"), 134);
    }

    // A branch that is a computation drops its local inside its poll when it panics (5), then the
    // tuple drops the other branch (3), then the frame's local (9).
    #[test]
    fn attack_p_computation_unwinds_in_its_poll() {
        let log = AtomicUsize::new(0);
        assert_eq!(run_to_end(&log, super::pos_select_attack::p(&log, PendingOnce(false))), (true, 539));
    }

    // Both branches wait on futures that never wake the task: the first poll is Pending and
    // nothing wakes the task, so no executor polls it again.
    #[test]
    fn attack_q_never_woken() {
        use std::sync::Arc;
        use std::task::Wake;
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
        let (b, c) = (std::future::pending::<()>(), std::future::pending::<()>());
        let mut fut = Box::pin(super::pos_select_attack::q(&log, b, c));
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(count.0.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[ignore = "runs in the child process of glue_aborts_before_c"]
    fn child_glue() {
        child("glue", || super::pos_glue_panics::f(&LOG));
    }

    #[test]
    #[ignore = "runs in the child process of glue_wired_aborts_before_c"]
    fn child_glue_wired() {
        child("glue_wired", || super::pos_glue_wired_panics::f(&LOG));
    }

    #[test]
    #[ignore = "runs in the child process of glue_nested_aborts_before_y"]
    fn child_glue_nested() {
        child("glue_nested", || super::pos_glue_nested_panics::f(&LOG));
    }

    // Field a logs and panics, field b logs and panics while that panic unwinds: abort.
    #[test]
    fn glue_aborts_before_c() {
        assert_eq!(log_at_abort("glue"), 12);
    }

    // The drop method panics, field a logs, field b logs and panics while that panic unwinds:
    // abort.
    #[test]
    fn glue_wired_aborts_before_c() {
        assert_eq!(log_at_abort("glue_wired"), 12);
    }

    // The inner struct's a logs and panics, its b logs and panics while that panic unwinds:
    // abort before the outer struct drops y.
    #[test]
    fn glue_nested_aborts_before_y() {
        assert_eq!(log_at_abort("glue_nested"), 12);
    }

    // Branch 1 logs and panics, branch 2 logs and panics while that panic unwinds: abort.
    #[test]
    fn drops3_aborts_before_branch_3() {
        assert_eq!(log_at_abort("drops3"), 12);
    }

    // Branch 1 logs, branch 2 logs and panics, branch 3 logs and panics while that panic
    // unwinds: abort.
    #[test]
    fn drops4_aborts_before_branch_4() {
        assert_eq!(log_at_abort("drops4"), 123);
    }

    // The values that tests/lean/select_pos_std_flat_map*.lean and select_pos_std_range_u32.lean
    // state for the models.
    #[test]
    fn std_flat_map_values() {
        assert_eq!(crate::pos_std_flat_map::f(), Some((1, 2)));
        assert_eq!(crate::pos_std_flat_map_map::f(), Some(21));
        assert_eq!(crate::pos_std_range_u32::f(4), 6);
        assert_eq!(crate::neg_std_flat_map_vec::f(), Some(0));
        assert_eq!(crate::neg_std_flat_map_once::f(), Some(0));
        assert_eq!(crate::neg_std_flat_map_param::f(), Some(0));
        assert_eq!(crate::neg_std_skip_hint::f(), (2, Some(2)));
        assert_eq!(crate::neg_std_flat_map_impl::f(), Some(0));
    }

    // What Rust returns for the programs of dependency code without a model, which the
    // extraction refuses.
    #[test]
    fn dep_values() {
        assert_eq!(crate::neg_dep_unwrap_or::f(300), 300);
        assert_eq!(crate::neg_dep_unwrap_or::f(70000), 0);
        assert_eq!(crate::neg_dep_option_xor::f(Some(1), None), Some(1));
        assert_eq!(crate::neg_dep_option_xor::f(Some(1), Some(2)), None);
        assert_eq!(crate::neg_dep_slice_inclusive::f(&[1, 2, 3]), 2);
        assert_eq!(crate::neg_dep_bound_inclusive::f(&[1, 2, 3]), 2);
        assert_eq!(crate::neg_dep_vec_from_slice::f(&[1, 2]), 2);
        assert!(crate::neg_dep_option_lt::f(1, 2));
        assert!(!crate::neg_dep_option_lt::f(2, 1));
    }

    // The run of pos_fnptr_lock::f in Rust: inc through the guard, then triple, then the old inc.
    #[test]
    fn fnptr_lock_value() {
        assert_eq!(crate::pos_fnptr_lock::f(), 271);
    }

    // The run of pos_residency::f in Rust: two blobs' residency lists linked, moved, popped and
    // unlinked through an AHashMap and a std hash_map entry.
    #[test]
    fn residency_value() {
        assert_eq!(crate::pos_residency::f(), 9992110);
    }

    // The runs of rr_mutex::f in Rust, with an old part that panics and with a quiet one:
    // whether a panic escaped, the log, and the part the mutex holds after the run. The mutex
    // is leaked, so its value never drops.
    #[test]
    fn rr_mutex_values() {
        use crate::rr_mutex::{f, D};
        for (old, want) in [(9, (true, 9, Some(2))), (1, (false, 1, Some(2)))] {
            let log: &'static AtomicUsize = Box::leak(Box::new(AtomicUsize::new(0)));
            let m = Box::leak(Box::new(parking_lot::Mutex::new((false, Some(D { log, id: old })))));
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(m, log)));
            let part = m.lock().1.as_ref().map(|d| d.id);
            assert_eq!((r.is_err(), log.load(Ordering::Relaxed), part), want);
        }
    }
}
