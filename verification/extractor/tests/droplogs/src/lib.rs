//! Runs the drop-log cases of tests/inputs in Rust. Each row is the log a run leaves: the
//! digits the destructors appended, with P in front when a panic escaped the run.
#![allow(dead_code)]
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::panic::{catch_unwind, AssertUnwindSafe};

#[path = "../../inputs/rdx_cancel_nested.rs"]
mod rdx_cancel_nested;
#[path = "../../inputs/rdx_unwind.rs"]
mod rdx_unwind;
#[path = "../../inputs/rdx_partial_tuple.rs"]
mod rdx_partial_tuple;
#[path = "../../inputs/rdx_loop_flag.rs"]
mod rdx_loop_flag;
#[path = "../../inputs/rdx_async_block.rs"]
mod rdx_async_block;
#[path = "../../inputs/rdx_shadow.rs"]
mod rdx_shadow;
#[path = "../../inputs/rdx_temps.rs"]
mod rdx_temps;
#[path = "../../inputs/rdx_borrow_dtor.rs"]
mod rdx_borrow_dtor;
#[path = "../../inputs/rdx_replace.rs"]
mod rdx_replace;
#[path = "../../inputs/rdx_early.rs"]
mod rdx_early;
#[path = "../../inputs/rdx_uw_call.rs"]
mod rdx_uw_call;
#[path = "../../inputs/rdx_uw_flag.rs"]
mod rdx_uw_flag;
#[path = "../../inputs/rdx_uw_frames.rs"]
mod rdx_uw_frames;
#[path = "../../inputs/rdx_uw_async.rs"]
mod rdx_uw_async;
#[path = "../../inputs/rdx_uw_assert.rs"]
mod rdx_uw_assert;
#[path = "../../inputs/rdx_uw_mut.rs"]
mod rdx_uw_mut;
#[path = "../../inputs/rdx_uw_part.rs"]
mod rdx_uw_part;
#[path = "../../inputs/rdx_uw_loop.rs"]
mod rdx_uw_loop;
#[path = "../../inputs/rdx_uw_lent.rs"]
mod rdx_uw_lent;
#[path = "../../inputs/rdx_uw_truncate.rs"]
mod rdx_uw_truncate;
#[path = "../../inputs/rdx_uw_lentsync.rs"]
mod rdx_uw_lentsync;
#[path = "../../inputs/rdx_uw_sync.rs"]
mod rdx_uw_sync;
#[path = "../../inputs/rdx_uw_paged.rs"]
mod rdx_uw_paged;
#[path = "../../inputs/rdx_uw_paged_drop.rs"]
mod rdx_uw_paged_drop;
#[path = "../../inputs/rdx_uw_dropwrite.rs"]
mod rdx_uw_dropwrite;
#[path = "../../inputs/rdx_uw_dropwrite_enum.rs"]
mod rdx_uw_dropwrite_enum;
#[path = "../../inputs/rdx_rr_two_guards_field2.rs"]
mod rdx_rr_two_guards_field2;
#[path = "../../inputs/rdx_order_destruct.rs"]
mod rdx_order_destruct;
#[path = "../../inputs/rdx_uw_writer.rs"]
mod rdx_uw_writer;
#[path = "../../inputs/rdx_uw_meta.rs"]
mod rdx_uw_meta;
#[path = "../../inputs/rdx_uw_rpit.rs"]
mod rdx_uw_rpit;
#[path = "../../inputs/rdx_uw_args.rs"]
mod rdx_uw_args;
#[path = "../../inputs/rdx_uw_term.rs"]
mod rdx_uw_term;
#[path = "../../inputs/rdx_uw_rpit_data.rs"]
mod rdx_uw_rpit_data;
#[path = "../../inputs/rdx_uw_rpit_named.rs"]
mod rdx_uw_rpit_named;
#[path = "../../inputs/rdx_uw_rpit_dyn.rs"]
mod rdx_uw_rpit_dyn;
#[path = "../../inputs/rdx_uw_refill.rs"]
mod rdx_uw_refill;
#[path = "../../inputs/rdx_uw_generic.rs"]
mod rdx_uw_generic;
#[path = "../../inputs/rdx_uw_opaque.rs"]
mod rdx_uw_opaque;
#[path = "../../inputs/rdx_uw_iter.rs"]
mod rdx_uw_iter;
#[path = "../../inputs/rdx_uw_iter2.rs"]
mod rdx_uw_iter2;
#[path = "../../inputs/rdx_uw_index.rs"]
mod rdx_uw_index;
#[path = "../../inputs/rdx_uw_rawpoll.rs"]
mod rdx_uw_rawpoll;
#[path = "../../inputs/rdx_handback.rs"]
mod rdx_handback;
#[path = "../../inputs/rdx_hb_inner.rs"]
mod rdx_hb_inner;
#[path = "../../inputs/rdx_hb_refill.rs"]
mod rdx_hb_refill;
#[path = "../../inputs/rdx_hb_attack.rs"]
mod rdx_hb_attack;
#[path = "../../inputs/rdx_hb_neg.rs"]
mod rdx_hb_neg;
#[path = "../../inputs/rdx_hb_neg_clear.rs"]
mod rdx_hb_neg_clear;
#[path = "../../inputs/rdx_hb_neg_retain.rs"]
mod rdx_hb_neg_retain;
#[path = "../../inputs/rdx_hb_neg_helper.rs"]
mod rdx_hb_neg_helper;
#[path = "../../inputs/rdx_hb_neg_trait.rs"]
mod rdx_hb_neg_trait;
#[path = "../../inputs/rdx_hb_view_call.rs"]
mod rdx_hb_view_call;
#[path = "../../inputs/rdx_hb_view_poll.rs"]
mod rdx_hb_view_poll;
#[path = "../../inputs/rdx_hb_view_assert.rs"]
mod rdx_hb_view_assert;
#[path = "../../inputs/rdx_hb_view_write.rs"]
mod rdx_hb_view_write;
#[path = "../../inputs/rdx_hb_view_nested.rs"]
mod rdx_hb_view_nested;
#[path = "../../inputs/rdx_hb_view_helper.rs"]
mod rdx_hb_view_helper;
#[path = "../../inputs/rdx_hb_neg_unchecked.rs"]
mod rdx_hb_neg_unchecked;
#[path = "../../inputs/rdx_hb_neg_getmut.rs"]
mod rdx_hb_neg_getmut;
#[path = "../../inputs/rdx_hb_neg_asmut.rs"]
mod rdx_hb_neg_asmut;
#[path = "../../inputs/rdx_fix_drops.rs"]
mod rdx_fix_drops;
#[path = "../../inputs/rdx_glue.rs"]
mod rdx_glue;
#[path = "../../inputs/rdx_slice_drop.rs"]
mod rdx_slice_drop;
#[path = "../../inputs/rdx_built.rs"]
mod rdx_built;
#[path = "../../inputs/rdx_uw_fnst.rs"]
mod rdx_uw_fnst;
#[path = "../../inputs/rdx_uw_offn.rs"]
mod rdx_uw_offn;
#[path = "../../inputs/rdx_arc_slice.rs"]
mod rdx_arc_slice;
#[path = "../../inputs/rdx_msg.rs"]
mod rdx_msg;
#[path = "../../inputs/rdx_uw_argl.rs"]
mod rdx_uw_argl;
#[path = "../../inputs/rdx_cl_shim.rs"]
mod rdx_cl_shim;
#[path = "../../inputs/rdx_cl_twovals.rs"]
mod rdx_cl_twovals;
#[path = "../../inputs/rdx_cl_ret.rs"]
mod rdx_cl_ret;
#[path = "../../inputs/rdx_cl_hold.rs"]
mod rdx_cl_hold;
#[path = "../../inputs/rdx_cl_uncalled.rs"]
mod rdx_cl_uncalled;
#[path = "../../inputs/neg_cl_box.rs"]
mod neg_cl_box;
#[path = "../../inputs/rdx_cl_nested.rs"]
mod rdx_cl_nested;
#[path = "../../inputs/neg_cl_held_shim.rs"]
mod neg_cl_held_shim;
#[path = "../../inputs/neg_cl_held_outer.rs"]
mod neg_cl_held_outer;
#[path = "../../inputs/neg_cl_held_once.rs"]
mod neg_cl_held_once;
#[path = "../../inputs/neg_cl_held_drop.rs"]
mod neg_cl_held_drop;
#[path = "../../inputs/neg_cl_held_bound.rs"]
mod neg_cl_held_bound;
#[path = "../../inputs/rdx_uw_refill_part.rs"]
mod rdx_uw_refill_part;
#[path = "../../inputs/rdx_argl_fnptr.rs"]
mod rdx_argl_fnptr;
#[path = "../../inputs/lean_fnptr_field.rs"]
mod lean_fnptr_field;
#[path = "../../inputs/lean_fnptr_table.rs"]
mod lean_fnptr_table;
#[path = "../../inputs/lean_fnptr_closure.rs"]
mod lean_fnptr_closure;
#[path = "../../inputs/lean_fnptr_core.rs"]
mod lean_fnptr_core;
#[path = "../../inputs/lean_fnptr_unseen.rs"]
mod lean_fnptr_unseen;
#[path = "../../inputs/lean_fnptr_cycle.rs"]
mod lean_fnptr_cycle;
#[path = "../../inputs/neg_fnptr_generic.rs"]
mod neg_fnptr_generic;
#[path = "../../inputs/neg_fnptr_recurse.rs"]
mod neg_fnptr_recurse;
#[path = "../../inputs/lean_carrier_struct.rs"]
mod lean_carrier_struct;
#[path = "../../inputs/lean_hashmap_entry.rs"]
mod lean_hashmap_entry;
#[path = "../../inputs/rdx_argl_field.rs"]
mod rdx_argl_field;
#[path = "../../inputs/rdx_argl_ret.rs"]
mod rdx_argl_ret;
#[path = "../../inputs/rdx_argl_option.rs"]
mod rdx_argl_option;
#[path = "../../inputs/rdx_argl_twice_root.rs"]
mod rdx_argl_twice_root;
#[path = "../../inputs/rdx_argl_item.rs"]
mod rdx_argl_item;
#[path = "../../inputs/rdx_argl_borrow.rs"]
mod rdx_argl_borrow;
#[path = "../../inputs/rdx_argl_unselected.rs"]
mod rdx_argl_unselected;
#[path = "../../inputs/rdx_rr_refmut.rs"]
mod rdx_rr_refmut;
#[path = "../../inputs/rdx_rr_whole.rs"]
mod rdx_rr_whole;
#[path = "../../inputs/rdx_rr_local.rs"]
mod rdx_rr_local;
#[path = "../../inputs/rdx_rr_vec_index.rs"]
mod rdx_rr_vec_index;
#[path = "../../inputs/rdx_rr_struct_vec.rs"]
mod rdx_rr_struct_vec;
#[path = "../../inputs/rdx_rr_as_mut.rs"]
mod rdx_rr_as_mut;
#[path = "../../inputs/rdx_rr_guard_vec.rs"]
mod rdx_rr_guard_vec;
#[path = "../../inputs/rdx_rr_holder.rs"]
mod rdx_rr_holder;
#[path = "../../inputs/rdx_rr_two_writes.rs"]
mod rdx_rr_two_writes;
#[path = "../../inputs/rdx_rr_part_ref.rs"]
mod rdx_rr_part_ref;
#[path = "../../inputs/rdx_rr_two_guards.rs"]
mod rdx_rr_two_guards;
#[path = "../../inputs/rdx_rr_live.rs"]
mod rdx_rr_live;
#[path = "../../inputs/rdx_rr_live_local.rs"]
mod rdx_rr_live_local;
#[path = "../../inputs/rdx_rr_nested.rs"]
mod rdx_rr_nested;
#[path = "../../inputs/rdx_rr_closure.rs"]
mod rdx_rr_closure;
#[path = "../../inputs/rdx_rr_closure_in.rs"]
mod rdx_rr_closure_in;
#[path = "../../inputs/rdx_rr_lent.rs"]
mod rdx_rr_lent;
#[path = "../../inputs/rdx_cl_take.rs"]
mod rdx_cl_take;
#[path = "../../inputs/rdx_rr_writes_first.rs"]
mod rdx_rr_writes_first;
#[path = "../../inputs/rdx_rr_loop.rs"]
mod rdx_rr_loop;
#[path = "../../inputs/rdx_rr_reborrows.rs"]
mod rdx_rr_reborrows;
#[path = "../../inputs/rdx_rr_branch.rs"]
mod rdx_rr_branch;
#[path = "../../inputs/rdx_rr_branch_local.rs"]
mod rdx_rr_branch_local;
#[path = "../../inputs/rdx_rr_match.rs"]
mod rdx_rr_match;
#[path = "../../inputs/rdx_rr_rebind.rs"]
mod rdx_rr_rebind;
#[path = "../../inputs/rdx_rr_reborrow_phi.rs"]
mod rdx_rr_reborrow_phi;
#[path = "../../inputs/rdx_rr_owners.rs"]
mod rdx_rr_owners;
#[path = "../../inputs/rdx_rr_param.rs"]
mod rdx_rr_param;
#[path = "../../inputs/rdx_rr_lent_branch.rs"]
mod rdx_rr_lent_branch;
#[path = "../../inputs/rdx_uw_refill_moved.rs"]
mod rdx_uw_refill_moved;
// The production utils thread_local.rs and the Rust side of the kernel tests of its generated
// Lean (cached.rs). Its doc example names the utils crate, so it stays out of doctests.
#[cfg(not(doctest))]
#[path = "../../../../../utils/src/thread_local.rs"]
mod utils_thread_local;
#[cfg(test)]
mod cached;

/// Pending at its first poll, ready at the second: M.yield of the Lean side.
#[derive(Clone, Copy)]
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

fn y() -> YieldOnce {
    YieldOnce(false)
}

/// Panics at its first poll: an awaited request that panics, M.panic of the Lean side.
struct Boom;

impl Future for Boom {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        panic!("boom")
    }
}

fn log() -> &'static AtomicUsize {
    Box::leak(Box::new(AtomicUsize::new(0)))
}

/// How a run treats the future: dropped before its first poll, polled once and dropped, or
/// polled to its end and dropped.
#[derive(Clone, Copy)]
enum Mode {
    Unpolled,
    Cancel,
    End,
}

/// The log of one run of the future that make returns, with P in front when a panic escaped.
fn run<Fut: Future>(make: impl FnOnce(&'static AtomicUsize) -> Fut, mode: Mode) -> String {
    let log = log();
    let r = catch_unwind(AssertUnwindSafe(|| {
        let mut fut = Box::pin(make(log));
        let mut cx = Context::from_waker(Waker::noop());
        match mode {
            Mode::Unpolled => {}
            Mode::Cancel => {
                let _ = fut.as_mut().poll(&mut cx);
            }
            Mode::End => while fut.as_mut().poll(&mut cx).is_pending() {},
        }
        drop(fut);
    }));
    let v = log.load(Ordering::Relaxed);
    if r.is_ok() { format!("{v}") } else { format!("P {v}") }
}

/// The log of a synchronous function, with P in front when a panic escaped.
fn sync(f: impl FnOnce(&'static AtomicUsize)) -> String {
    let log = log();
    let r = catch_unwind(AssertUnwindSafe(|| f(log)));
    let v = log.load(Ordering::Relaxed);
    if r.is_ok() { format!("{v}") } else { format!("P {v}") }
}

/// Every row: the case, the run, the log.
fn rows() -> Vec<(String, String)> {
    use Mode::*;
    let mut v: Vec<(String, String)> = Vec::new();
    let mut add = |name: &str, log: String| v.push((name.to_string(), log));
    for m in [Cancel, End] {
        let k = if matches!(m, Cancel) { "cancel" } else { "end" };
        add(&format!("cancel_nested {k}"), run(|l| rdx_cancel_nested::f(l, y()), m));
        add(&format!("unwind {k}"), run(|l| rdx_unwind::f(l, y()), m));
        for give in [false, true] {
            add(&format!("partial_tuple give={give} {k}"), run(|l| rdx_partial_tuple::f(l, give, y()), m));
            add(&format!("replace give={give} {k}"), run(|l| rdx_replace::f(l, give, y()), m));
        }
        for start in 0..4 {
            add(&format!("loop_flag start={start} {k}"), run(|l| rdx_loop_flag::f(l, start, y()), m));
        }
        add(&format!("shadow {k}"), run(|l| rdx_shadow::f(l, y()), m));
        add(&format!("temps {k}"), run(|l| rdx_temps::f(l, y()), m));
        add(&format!("borrow_dtor {k}"), run(|l| rdx_borrow_dtor::f(l, y()), m));
        for fail in [false, true] {
            add(&format!("early fail={fail} {k}"), run(|l| rdx_early::f(l, fail, y()), m));
        }
    }
    for m in [Unpolled, Cancel, End] {
        let k = match m { Unpolled => "unpolled", Cancel => "cancel", End => "end" };
        add(&format!("async_block {k}"), run(|l| rdx_async_block::f(l, y()), m));
        add(&format!("early h {k}"), run(|l| rdx_early::h(l, rdx_early::D { log: l, id: 9 }, y()), m));
    }
    add("unwind g", sync(rdx_unwind::g));
    for fail in [false, true] {
        add(&format!("uw_call fail={fail}"), sync(|l| rdx_uw_call::f(l, fail)));
    }
    for give in [false, true] {
        add(&format!("uw_flag give={give}"), sync(|l| rdx_uw_flag::f(l, give)));
    }
    add("uw_frames", sync(rdx_uw_frames::f));
    for m in [Cancel, End] {
        let k = if matches!(m, Cancel) { "cancel" } else { "end" };
        add(&format!("uw_async f {k}"), run(|l| rdx_uw_async::f(l, y()), m));
        add(&format!("uw_async g {k}"), run(|l| rdx_uw_async::g(l, y()), m));
    }
    for n in [0, usize::MAX] {
        add(&format!("uw_assert n={n}"), sync(|l| { rdx_uw_assert::f(l, n); }));
    }
    add("uw_mut", sync(rdx_uw_mut::f));
    add("uw_part", sync(rdx_uw_part::f));
    for at in [1, 5] {
        add(&format!("uw_loop at={at}"), sync(|l| rdx_uw_loop::f(l, at)));
    }
    for m in [Cancel, End] {
        let k = if matches!(m, Cancel) { "cancel" } else { "end" };
        add(&format!("uw_lent f {k}"), run(|l| rdx_uw_lent::f(l, y()), m));
        add(&format!("uw_lent g {k}"), run(|l| rdx_uw_lent::g(l, y()), m));
        add(&format!("uw_lent h {k}"), run(|l| rdx_uw_lent::h(l, y()), m));
        add(&format!("uw_lent k {k}"), run(|l| rdx_uw_lent::k(l, y()), m));
        for give in [true, false] {
            add(&format!("uw_lent p give={give} {k}"), run(|l| rdx_uw_lent::p(l, y(), give), m));
        }
        add(&format!("uw_lentsync {k}"), run(|l| rdx_uw_lentsync::f(l, y()), m));
        add(&format!("uw_lent q x panics {k}"), run(|l| rdx_uw_lent::q(l, y(), Boom), m));
        add(&format!("uw_lent q w panics {k}"), run(|l| rdx_uw_lent::q(l, Boom, y()), m));
        add(&format!("uw_lent q {k}"), run(|l| rdx_uw_lent::q(l, y(), y()), m));
    }
    add("uw_truncate", sync(rdx_uw_truncate::f));
    add("uw_sync f", sync(rdx_uw_sync::f));
    add("uw_sync b", sync(rdx_uw_sync::b));
    add("uw_sync c", sync(rdx_uw_sync::c));
    for give in [false, true] {
        add(&format!("uw_sync e give={give}"), sync(|l| rdx_uw_sync::e(l, give)));
    }
    for fail in [true, false] {
        add(&format!("uw_paged f fail={fail}"), sync(|l| rdx_uw_paged::f(l, fail)));
    }
    add("uw_paged b", sync(rdx_uw_paged::b));
    for keep in [false, true] {
        add(&format!("uw_paged c keep={keep}"), sync(|l| rdx_uw_paged::c(l, keep)));
    }
    add("uw_paged e", sync(rdx_uw_paged::e));
    add("uw_paged_drop f", sync(rdx_uw_paged_drop::f));
    add("uw_dropwrite f", sync(rdx_uw_dropwrite::f));
    add("uw_dropwrite g", sync(rdx_uw_dropwrite::g));
    add("uw_dropwrite h", sync(rdx_uw_dropwrite::h));
    add("uw_dropwrite k", sync(rdx_uw_dropwrite::k));
    add("uw_dropwrite m", sync(rdx_uw_dropwrite::m));
    add("uw_dropwrite n", sync(rdx_uw_dropwrite::n));
    add("uw_dropwrite p", sync(rdx_uw_dropwrite::p));
    add("order_destruct f", sync(rdx_order_destruct::f));
    for fail in [true, false] {
        add(&format!("uw_rpit f fail={fail}"), run(|l| rdx_uw_rpit::f(l, fail), End));
        add(&format!("uw_rpit block fail={fail}"), run(|l| rdx_uw_rpit::f_block(l, fail), End));
        add(&format!("uw_rpit wrap fail={fail}"), run(|l| rdx_uw_rpit::f_wrap(l, fail), End));
        add(&format!("uw_rpit default fail={fail}"), run(|l| rdx_uw_rpit::f_default(l, fail), End));
        add(&format!("uw_rpit self fail={fail}"), run(|l| rdx_uw_rpit::f_self(l, fail), End));
    }
    for (size, ok) in [(8, true), (7, true), (8, false)] {
        add(&format!("uw_args f size={size} ok={ok}"), sync(|l| { rdx_uw_args::f(l, size, ok); }));
    }
    for size in [8, 7] {
        add(&format!("uw_args g size={size}"), sync(|l| { rdx_uw_args::g(l, size); }));
        add(&format!("uw_args h size={size}"), sync(|l| { rdx_uw_args::h(l, size); }));
    }
    for size in [8, 7] {
        add(&format!("uw_args h2 size={size}"), sync(|l| { rdx_uw_args::h2(l, size); }));
        add(&format!("uw_args h3 size={size}"), sync(|l| { rdx_uw_args::h3(l, size); }));
        add(&format!("uw_args h4 size={size}"), sync(|l| { rdx_uw_args::h4(l, size); }));
    }
    for fail in [false, true] {
        add(&format!("uw_args h5 fail={fail}"), sync(|l| { rdx_uw_args::h5(l, fail); }));
        add(&format!("uw_args h6 fail={fail}"), sync(|l| { rdx_uw_args::h6(l, fail); }));
    }
    for size in [8, 7] {
        add(&format!("uw_term f size={size}"), sync(|l| { rdx_uw_term::f(l, size); }));
    }
    for (size, late) in [(8, false), (7, false), (8, true)] {
        for m in [Cancel, End] {
            let k = if matches!(m, Cancel) { "cancel" } else { "end" };
            let name = format!("uw_term await size={size} late={late} {k}");
            add(&name, run(|l| rdx_uw_term::f_await(l, size, late, y()), m));
        }
    }
    for fail in [false, true] {
        add(&format!("uw_term ref fail={fail}"), sync(|l| { rdx_uw_term::f_ref(l, fail); }));
    }
    for (mv, fail) in [(false, false), (true, false), (true, true)] {
        let name = format!("uw_term cond mv={mv} fail={fail}");
        add(&name, sync(|l| { rdx_uw_term::f_cond(l, mv, fail); }));
    }
    for (e, mk) in [(9, 9), (1, 9), (9, 0)] {
        add(&format!("uw_term loop e={e} m={mk}"), sync(|l| { rdx_uw_term::f_loop(l, e, mk); }));
    }
    add("uw_refill f", sync(rdx_uw_refill::f));
    for m in [Cancel, End] {
        let k = if matches!(m, Cancel) { "cancel" } else { "end" };
        add(&format!("uw_refill g {k}"), run(|l| rdx_uw_refill::g(l, y()), m));
    }
    add("uw_refill h", sync(rdx_uw_refill::h));
    add("uw_refill k", sync(rdx_uw_refill::k));
    add("uw_refill m", sync(rdx_uw_refill::m));
    add("uw_index f", sync(rdx_uw_index::f));
    for m in [Cancel, End] {
        let k = if matches!(m, Cancel) { "cancel" } else { "end" };
        add(&format!("uw_index g {k}"), run(|l| rdx_uw_index::g(l, y()), m));
    }
    add("uw_index h", sync(rdx_uw_index::h));
    add("uw_index k", sync(rdx_uw_index::k));
    add("uw_index m", sync(rdx_uw_index::m));
    add("uw_index n", sync(rdx_uw_index::n));
    add("uw_generic", sync(rdx_uw_generic::f));
    add("uw_opaque", sync(rdx_uw_opaque::f));
    add("uw_iter f", sync(rdx_uw_iter::f));
    add("uw_iter g", sync(rdx_uw_iter::g));
    add("uw_iter h", sync(rdx_uw_iter::h));
    add("uw_iter k", sync(rdx_uw_iter::k));
    add("uw_iter m", sync(rdx_uw_iter::m));
    add("uw_iter2 f", sync(rdx_uw_iter2::f));
    add("uw_iter2 g", sync(rdx_uw_iter2::g));
    add("uw_iter2 h", sync(rdx_uw_iter2::h));
    add("uw_iter2 k", sync(rdx_uw_iter2::k));
    for m in [Cancel, End] {
        let k = if matches!(m, Cancel) { "cancel" } else { "end" };
        add(&format!("uw_rawpoll {k}"), run(rdx_uw_rawpoll::f, m));
        add(&format!("uw_rawpoll h {k}"), run(rdx_uw_rawpoll::h, m));
    }
    for m in [Cancel, End] {
        let k = if matches!(m, Cancel) { "cancel" } else { "end" };
        add(&format!("handback f {k}"), run(rdx_handback::f, m));
        add(&format!("handback g {k}"), run(rdx_handback::g, m));
        add(&format!("handback h {k}"), run(rdx_handback::h, m));
        add(&format!("handback k {k}"), run(rdx_handback::k, m));
        add(&format!("handback m {k}"), run(rdx_handback::m, m));
        add(&format!("handback n {k}"), run(rdx_handback::n, m));
    }
    for m in [Cancel, End] {
        let k = if matches!(m, Cancel) { "cancel" } else { "end" };
        add(&format!("hb_inner f {k}"), run(rdx_hb_inner::f, m));
        add(&format!("hb_inner g {k}"), run(rdx_hb_inner::g, m));
        add(&format!("hb_inner h {k}"), run(rdx_hb_inner::h, m));
        add(&format!("hb_inner k {k}"), run(rdx_hb_inner::k, m));
        add(&format!("hb_inner m {k}"), run(|l| rdx_hb_inner::m(l, y()), m));
        add(&format!("hb_refill f {k}"), run(rdx_hb_refill::f, m));
        add(&format!("hb_refill g {k}"), run(rdx_hb_refill::g, m));
        add(&format!("hb_refill h {k}"), run(rdx_hb_refill::h, m));
        add(&format!("hb_refill k {k}"), run(rdx_hb_refill::k, m));
        add(&format!("hb_refill m {k}"), run(rdx_hb_refill::m, m));
        add(&format!("hb_attack f {k}"), run(rdx_hb_attack::f, m));
        add(&format!("hb_attack g {k}"), run(rdx_hb_attack::g, m));
        add(&format!("hb_attack h {k}"), run(rdx_hb_attack::h, m));
        add(&format!("hb_attack k {k}"), run(rdx_hb_attack::k, m));
        add(&format!("hb_attack m {k}"), run(rdx_hb_attack::m, m));
        add(&format!("hb_view_write {k}"), run(rdx_hb_view_write::f, m));
    }
    for at in [0, 1, 2, 9] {
        add(&format!("fix_drops at={at}"), sync(|l| rdx_fix_drops::f(l, at)));
    }
    add("fix_pass", sync(rdx_fix_drops::g));
    for k in 0..7 {
        add(&format!("glue k={k}"), sync(|l| rdx_glue::f(l, k)));
    }
    add("uw_fnst f", sync(rdx_uw_fnst::f));
    add("uw_fnst take", sync(rdx_uw_fnst::p_take));
    add("uw_fnst guard", sync(|l| {
        rdx_uw_fnst::p_guard(l);
    }));
    add("uw_fnst once", sync(rdx_uw_fnst::p_once));
    add("uw_fnst nested", sync(rdx_uw_fnst::p_nested));
    // Callables of a caller that is not extracted, each owning its state.
    use rdx_uw_fnst::D;
    add("uw_fnst ext push", sync(|log| {
        let mut v = vec![D { log, id: 2 }];
        rdx_uw_fnst::fill(log, move || {
            v.push(D { log, id: 3 });
            panic!("boom")
        });
    }));
    add("uw_fnst ext take", sync(|log| {
        let mut slot = Some(D { log, id: 2 });
        rdx_uw_fnst::fill(log, move || {
            let _d = slot.take();
            panic!("boom")
        });
    }));
    add("uw_fnst ext owned", sync(|log| {
        let g = D { log, id: 4 };
        rdx_uw_fnst::fill(log, move || {
            let _r = &g;
            panic!("boom")
        });
    }));
    for boom in 0..4 {
        add(&format!("arc_slice f boom={boom}"), sync(|l| rdx_arc_slice::f(l, boom)));
    }
    for boom in [0, 2] {
        add(&format!("arc_slice k boom={boom}"), sync(|l| rdx_arc_slice::k(l, boom)));
    }
    for boom in [0, 3] {
        add(&format!("arc_slice i boom={boom}"), sync(|l| rdx_arc_slice::i(l, boom)));
    }
    for boom in [0, 2] {
        add(&format!("arc_slice g boom={boom}"), sync(|l| rdx_arc_slice::g(l, boom)));
    }
    add("uw_offn f", sync(rdx_uw_offn::f));
    add("uw_offn ref", sync(rdx_uw_offn::p_ref));
    add("uw_offn panic", sync(rdx_uw_offn::p_panic));
    add("uw_offn cell", sync(rdx_uw_offn::p_cell));
    add("uw_offn two", sync(rdx_uw_offn::p_two));
    // Callables that take lent over their &mut arguments (fnstate.rs arg_lent).
    add("uw_argl write", sync(|l| {
        rdx_uw_argl::f(l);
    }));
    add("uw_argl keep", sync(|l| {
        rdx_uw_argl::p_keep(l);
    }));
    add("uw_argl ok", sync(|l| {
        rdx_uw_argl::p_ok(l);
    }));
    add("uw_argl owned", sync(|l| {
        rdx_uw_argl::p_owned(l);
    }));
    add("uw_argl pass", sync(|l| {
        rdx_uw_argl::p_pass(l);
    }));
    add("uw_argl two", sync(rdx_uw_argl::p_two));
    add("uw_argl twice", sync(rdx_uw_argl::p_twice));
    // Callables of a caller that is not extracted.
    add("uw_argl ext write", sync(|l| {
        rdx_uw_argl::reset_slot(l, |d| {
            d.id = 5;
            panic!("boom")
        });
    }));
    add("uw_argl ext ok", sync(|l| {
        rdx_uw_argl::reset_slot(l, |d| {
            d.id = 7;
            d.id
        });
    }));
    for k in 0..7 {
        add(&format!("msg k={k}"), sync(|l| rdx_msg::f(l, k)));
    }
    // A drop and replace of a part of a local whose old value panics (drops_gen.rs local_refills).
    add("uw_refill_part f", sync(rdx_uw_refill_part::f));
    add("uw_refill_part quiet", sync(rdx_uw_refill_part::p_quiet));
    add("uw_refill_moved f", sync(rdx_uw_refill_moved::f));
    add("uw_refill_moved quiet", sync(rdx_uw_refill_moved::p_quiet));
    add("cl_take f", format!("{}", rdx_cl_take::f()));
    // A drop and replace through a reference whose old value panics: the new value stays behind
    // the reference, and a row of a cell adds what the cell holds after the run.
    for (name, log) in rr_rows() {
        add(name, log);
    }
    // The drop of a callable value (Std/FnState.lean Callable). Each run also checks the value the
    // function returns, which lean/rdx_cl_*.lean states: a wrong value panics the row.
    add("cl_shim f", sync(|l| assert_eq!(rdx_cl_shim::f(l), 2)));
    add("cl_shim unwind", sync(|l| {
        rdx_cl_shim::p_unwind(l);
    }));
    add("cl_shim forward", sync(|l| assert_eq!(rdx_cl_shim::p_forward(l), 1)));
    add("cl_twovals f", sync(|l| assert_eq!(rdx_cl_twovals::f(l), 1)));
    add("cl_twovals second", sync(|l| assert_eq!(rdx_cl_twovals::p_second(l), 2)));
    add("cl_ret f", sync(|l| assert_eq!(rdx_cl_ret::f(l), 0)));
    add("cl_ret call", sync(|l| assert_eq!(rdx_cl_ret::p_call(l), 2)));
    add("cl_hold f", sync(|l| assert_eq!(rdx_cl_hold::f(l), 8)));
    add("cl_hold option", sync(|l| assert_eq!(rdx_cl_hold::p_option(l), 1)));
    add("cl_hold option drop", sync(|l| assert_eq!(rdx_cl_hold::p_option_drop(l), 0)));
    add("cl_uncalled f", sync(|l| assert_eq!(rdx_cl_uncalled::f(l), 0)));
    add("cl_uncalled called", sync(|l| assert_eq!(rdx_cl_uncalled::p_called(l), 1)));
    add("cl_uncalled copy", sync(|l| assert_eq!(rdx_cl_uncalled::p_copy(l), 0)));
    add("cl_uncalled twice", sync(|l| assert_eq!(rdx_cl_uncalled::p_twice(l), 2)));
    // Callables of a caller that is not extracted: one whose drop adds 7 to the log.
    add("cl_uncalled ext drop", sync(|l| {
        let s = Seven(l);
        assert_eq!(rdx_cl_uncalled::maybe(false, move || {
            let _s = &s;
            5
        }), 0);
    }));
    add("cl_uncalled ext call", sync(|l| {
        let s = Seven(l);
        assert_eq!(rdx_cl_uncalled::maybe(true, move || {
            let _s = s;
            5
        }), 5);
    }));
    // Callables that own nothing, where a generic signature holds a callable type parameter.
    add("cl_nested f", sync(|l| assert_eq!(rdx_cl_nested::f(l), 21)));
    // The shapes of the paged writer (rdx_uw_writer): a sync whose flush fails before or after
    // its drain, a seal that fails while it holds a handle, an open that fails at its arithmetic.
    for m in [Cancel, End] {
        let k = if matches!(m, Cancel) { "cancel" } else { "end" };
        for n in [0, u64::MAX, 1 << 63] {
            add(&format!("uw_writer f n={n} {k}"), run(|l| rdx_uw_writer::f(l, y(), n), m));
        }
        for n in [0, u64::MAX] {
            add(&format!("uw_writer s n={n} {k}"), run(|l| rdx_uw_writer::s(l, y(), n), m));
        }
    }
    for pages in [1, u64::MAX] {
        add(&format!("uw_writer open pages={pages}"), sync(|l| {
            rdx_uw_writer::open_at(l, pages);
        }));
    }
    for n in [0, u64::MAX] {
        add(&format!("uw_writer a n={n}"), run(|l| rdx_uw_writer::a(l, n), End));
    }
    for (n, m) in [(0, 0), (u64::MAX, 0), (0, u64::MAX)] {
        add(&format!("uw_writer t n={n} m={m}"), run(|l| rdx_uw_writer::t(l, y(), n, m), End));
    }
    // The shapes of Metadata (rdx_uw_meta): a put whose clone or cursor step fails, a remove and
    // a constructor that fail at a checked step.
    for (n, c) in [(0, 0), (u64::MAX, 0), (0, 2)] {
        add(&format!("uw_meta put n={n} c={c}"), sync(|l| rdx_uw_meta::f(l, n, c)));
    }
    for n in [0, u64::MAX] {
        add(&format!("uw_meta remove n={n}"), sync(|l| rdx_uw_meta::remove_at(l, n)));
        add(&format!("uw_meta empty n={n}"), sync(|l| rdx_uw_meta::empty_at(l, n)));
    }
    for (a, b) in [(1, 2), (9, 5), (5, 9)] {
        add(&format!("slice vec {a}{b}"), sync(|l| rdx_slice_drop::vec_two(l, a, b)));
    }
    for (a, b) in [(1, 2), (9, 5)] {
        add(&format!("slice array {a}{b}"), sync(|l| rdx_slice_drop::array_two(l, a, b)));
    }
    for (a, b, c) in [(1, 2, 3), (9, 5, 6), (1, 9, 6)] {
        add(&format!("slice deque {a}{b}{c}"), sync(|l| rdx_slice_drop::deque_three(l, a, b, c)));
    }
    for (a, b, c) in [(1, 2, 3), (9, 5, 6)] {
        add(&format!("slice nested {a}{b}{c}"), sync(|l| rdx_slice_drop::vec_nested(l, a, b, c)));
        let s = sync(|l| rdx_slice_drop::vec_in_struct(l, a, b, c));
        add(&format!("slice struct {a}{b}{c}"), s);
    }
    for (a, b, c) in [(1, 2, 3), (1, 9, 5), (1, 2, 9), (9, 1, 2)] {
        add(&format!("built to_vec {a}{b}{c}"), sync(|l| rdx_built::to_vec_three(l, a, b, c)));
    }
    add("built from_fn flag", sync(rdx_built::from_fn_flag));
    v
}

/// A value whose drop adds 7 to the log (lean/rdx_cl_uncalled.lean addSeven).
struct Seven(&'static AtomicUsize);

impl Drop for Seven {
    fn drop(&mut self) {
        self.0.fetch_add(7, Ordering::Relaxed);
    }
}

/// The logs that lean/rdx_*.lean states for the generated Lean.
const EXPECTED: &[(&str, &str)] = &[
    ("cancel_nested cancel", "135"),
    ("unwind cancel", "P 321"),
    ("partial_tuple give=false cancel", "45123"),
    ("replace give=false cancel", "21"),
    ("partial_tuple give=true cancel", "15423"),
    ("replace give=true cancel", "21"),
    ("loop_flag start=0 cancel", "1"),
    ("loop_flag start=1 cancel", "1"),
    ("loop_flag start=2 cancel", "12"),
    ("loop_flag start=3 cancel", "12"),
    ("shadow cancel", "4312"),
    ("temps cancel", "21"),
    ("borrow_dtor cancel", "361"),
    ("early fail=false cancel", "21"),
    ("early fail=true cancel", "1"),
    ("cancel_nested end", "21435"),
    ("unwind end", "P 321"),
    ("partial_tuple give=false end", "45123"),
    ("replace give=false end", "1243"),
    ("partial_tuple give=true end", "15423"),
    ("replace give=true end", "2143"),
    ("loop_flag start=0 end", "12"),
    ("loop_flag start=1 end", "12"),
    ("loop_flag start=2 end", "12"),
    ("loop_flag start=3 end", "12"),
    ("shadow end", "1243"),
    ("temps end", "2134"),
    ("borrow_dtor end", "361"),
    ("early fail=false end", "21"),
    ("early fail=true end", "1"),
    ("async_block unpolled", "21"),
    ("early h unpolled", "9"),
    ("async_block cancel", "231"),
    ("early h cancel", "59"),
    ("async_block end", "213"),
    ("early h end", "95"),
    ("unwind g", "P 321"),
    ("uw_call fail=false", "21"),
    ("uw_call fail=true", "P 21"),
    ("uw_flag give=false", "P 21"),
    ("uw_flag give=true", "P 12"),
    ("uw_frames", "P 31"),
    ("uw_async f cancel", "1"),
    ("uw_async g cancel", "31"),
    ("uw_async f end", "P 21"),
    ("uw_async g end", "P 31"),
    ("uw_assert n=0", "1"),
    ("uw_assert n=18446744073709551615", "P 1"),
    ("uw_mut", "P 12"),
    ("uw_part", "P 12"),
    ("uw_loop at=1", "P 231"),
    ("uw_loop at=5", "2341"),
    ("uw_lent f cancel", "31"),
    ("uw_lent g cancel", "3514"),
    ("uw_lent h cancel", "361"),
    ("uw_lent k cancel", "1"),
    ("uw_lent p give=true cancel", "431"),
    ("uw_lent p give=false cancel", "314"),
    ("uw_lentsync cancel", "1"),
    ("uw_lent q x panics cancel", "12"),
    ("uw_lent q w panics cancel", "P 12"),
    ("uw_lent q cancel", "12"),
    ("uw_lent f end", "P 132"),
    ("uw_lent g end", "P 13524"),
    ("uw_lent h end", "P 1362"),
    ("uw_lent k end", "P 12"),
    ("uw_lent p give=true end", "P 4132"),
    ("uw_lent p give=false end", "P 1324"),
    ("uw_lentsync end", "P 12"),
    ("uw_lent q x panics end", "P 132"),
    ("uw_lent q w panics end", "P 12"),
    ("uw_lent q end", "132"),
    ("uw_truncate", "P 321"),
    ("uw_sync f", "P 1324"),
    ("uw_sync b", "P 12"),
    ("uw_sync c", "P 12"),
    ("uw_sync e give=false", "P 125"),
    ("uw_sync e give=true", "P 512"),
    ("uw_paged f fail=true", "P 129"),
    ("uw_paged f fail=false", "1239"),
    ("uw_paged b", "P 1243"),
    ("uw_paged c keep=false", "P 1352"),
    ("uw_paged c keep=true", "1352"),
    ("uw_paged e", "P 156"),
    ("uw_paged_drop f", "P 172"),
    ("uw_dropwrite f", "172"),
    ("uw_dropwrite g", "P 12"),
    ("uw_dropwrite h", "P 217"),
    ("uw_dropwrite k", "P 172"),
    ("uw_dropwrite m", "P 972"),
    ("uw_dropwrite n", "P 2173"),
    ("uw_dropwrite p", "P 12"),
    ("order_destruct f", "1111110"),
    ("uw_rpit f fail=true", "P 31"),
    ("uw_rpit block fail=true", "P 41"),
    ("uw_rpit wrap fail=true", "P 31"),
    ("uw_rpit default fail=true", "P 51"),
    ("uw_rpit self fail=true", "P 471"),
    ("uw_rpit f fail=false", "321"),
    ("uw_rpit block fail=false", "421"),
    ("uw_rpit wrap fail=false", "321"),
    ("uw_rpit default fail=false", "51"),
    ("uw_rpit self fail=false", "471"),
    ("uw_args f size=8 ok=true", "21"),
    ("uw_args f size=7 ok=true", "P 21"),
    ("uw_args f size=8 ok=false", "P 21"),
    ("uw_args g size=8", "231"),
    ("uw_args h size=8", "231"),
    ("uw_args g size=7", "P 231"),
    ("uw_args h size=7", "P 231"),
    ("uw_args h2 size=8", "231"),
    ("uw_args h3 size=8", "21"),
    ("uw_args h4 size=8", "221"),
    ("uw_args h2 size=7", "P 231"),
    ("uw_args h3 size=7", "P 21"),
    ("uw_args h4 size=7", "P 221"),
    ("uw_args h5 fail=false", "243"),
    ("uw_args h6 fail=false", "231"),
    ("uw_args h5 fail=true", "P 243"),
    ("uw_args h6 fail=true", "P 31"),
    ("uw_term f size=8", "21"),
    ("uw_term f size=7", "P 21"),
    ("uw_term await size=8 late=false cancel", "1"),
    ("uw_term await size=8 late=false end", "21"),
    ("uw_term await size=7 late=false cancel", "1"),
    ("uw_term await size=7 late=false end", "P 21"),
    ("uw_term await size=8 late=true cancel", "1"),
    ("uw_term await size=8 late=true end", "P 21"),
    ("uw_term ref fail=false", "21"),
    ("uw_term ref fail=true", "P 21"),
    ("uw_term cond mv=false fail=false", "4"),
    ("uw_term cond mv=true fail=false", "24"),
    ("uw_term cond mv=true fail=true", "P 24"),
    ("uw_term loop e=9 m=9", "242553"),
    ("uw_term loop e=1 m=9", "P 24253"),
    ("uw_term loop e=9 m=0", "P 243"),
    ("uw_refill f", "P 32"),
    ("uw_refill g cancel", "P 32"),
    ("uw_refill g end", "P 32"),
    ("uw_refill h", "P 32"),
    ("uw_refill k", "P 32"),
    ("uw_refill m", "P 32"),
    ("uw_index f", "P 342"),
    ("uw_index g cancel", "P 43"),
    ("uw_index g end", "P 342"),
    ("uw_index h", "P 342"),
    ("uw_index k", "P 4352"),
    ("uw_index m", "P 4352"),
    ("uw_index n", "P 36728"),
    ("uw_generic", "P 12"),
    ("uw_opaque", "P 12"),
    ("uw_iter f", "P 213"),
    ("uw_iter g", "P 231"),
    ("uw_iter h", "P 254"),
    ("uw_iter k", "P 213"),
    ("uw_iter m", "P 213"),
    ("uw_iter2 f", "P 9213"),
    ("uw_iter2 g", "P 251234"),
    ("uw_iter2 h", "P 251234"),
    ("uw_iter2 k", "P 2314"),
    ("uw_rawpoll cancel", "P 21"),
    ("uw_rawpoll h cancel", "P 21"),
    ("uw_rawpoll end", "P 21"),
    ("uw_rawpoll h end", "P 21"),
    ("handback f cancel", "P 129"),
    ("handback g cancel", "P 2139"),
    ("handback h cancel", "P 1259"),
    ("handback k cancel", "P 6479"),
    ("handback m cancel", "P 1329"),
    ("handback n cancel", "P 6479"),
    ("handback f end", "P 129"),
    ("handback g end", "P 2139"),
    ("handback h end", "P 1259"),
    ("handback k end", "P 6479"),
    ("handback m end", "P 1329"),
    ("handback n end", "P 6479"),
    ("hb_inner f cancel", "P 12569"),
    ("hb_inner g cancel", "P 51279"),
    ("hb_inner h cancel", "P 31259"),
    ("hb_inner k cancel", "P 1259"),
    ("hb_inner m cancel", "21759"),
    ("hb_refill f cancel", "P 13259"),
    ("hb_refill g cancel", "P 1329"),
    ("hb_refill h cancel", "P 153249"),
    ("hb_refill k cancel", "P 13259"),
    ("hb_refill m cancel", "P 16329"),
    ("hb_attack f cancel", "P 5129"),
    ("hb_attack g cancel", "P 129"),
    ("hb_attack h cancel", "P 129"),
    ("hb_attack k cancel", "P 129"),
    ("hb_attack m cancel", "P 129"),
    ("hb_view_write cancel", "P 6479"),
    ("hb_inner f end", "P 12569"),
    ("hb_inner g end", "P 51279"),
    ("hb_inner h end", "P 31259"),
    ("hb_inner k end", "P 1259"),
    ("hb_inner m end", "P 27159"),
    ("hb_refill f end", "P 13259"),
    ("hb_refill g end", "P 1329"),
    ("hb_refill h end", "P 153249"),
    ("hb_refill k end", "P 13259"),
    ("hb_refill m end", "P 16329"),
    ("hb_attack f end", "P 5129"),
    ("hb_attack g end", "P 129"),
    ("hb_attack h end", "P 129"),
    ("hb_attack k end", "P 129"),
    ("hb_attack m end", "P 129"),
    ("hb_view_write end", "P 6479"),
    ("fix_drops at=0", "P 1239"),
    ("fix_drops at=1", "P 239"),
    ("fix_drops at=2", "P 39"),
    ("fix_drops at=9", "12173121779"),
    ("fix_pass", "2341"),
    ("glue k=0", "123"),
    ("glue k=1", "P 123"),
    ("glue k=2", "P 123"),
    ("glue k=3", "P 123"),
    ("glue k=4", "P 123"),
    ("glue k=5", "P 912"),
    ("glue k=6", "P 1"),
    ("uw_fnst f", "P 123"),
    ("uw_fnst take", "P 21"),
    ("uw_fnst guard", "P 41"),
    ("uw_fnst once", "P 41"),
    ("uw_fnst nested", "P 51623"),
    ("uw_fnst ext push", "P 123"),
    ("uw_fnst ext take", "P 21"),
    ("uw_fnst ext owned", "P 14"),
    ("arc_slice f boom=0", "777456123"),
    ("arc_slice f boom=1", "P 7123"),
    ("arc_slice f boom=2", "P 774123"),
    ("arc_slice f boom=3", "P 77745123"),
    ("arc_slice k boom=0", "777456123"),
    ("arc_slice k boom=2", "P 774123"),
    ("arc_slice i boom=0", "777456123"),
    ("arc_slice i boom=3", "P 77745123"),
    ("arc_slice g boom=0", "777123456"),
    ("arc_slice g boom=2", "P 774123"),
    ("uw_offn f", "12"),
    ("uw_offn ref", "123"),
    ("uw_offn panic", "P 15"),
    ("uw_offn cell", "P 2"),
    ("uw_offn two", "11"),
    ("uw_argl write", "P 51"),
    ("uw_argl keep", "P 21"),
    ("uw_argl ok", "71"),
    ("uw_argl owned", "P 451"),
    ("uw_argl pass", "P 513"),
    ("uw_argl two", "P 86"),
    ("uw_argl twice", "P 9"),
    ("uw_argl ext write", "P 51"),
    ("uw_argl ext ok", "71"),
    ("msg k=0", "P 1"),
    ("msg k=1", "P 12"),
    ("msg k=2", "P 311"),
    ("msg k=3", "P 1"),
    ("msg k=4", "P 1"),
    ("msg k=5", "P 5"),
    ("msg k=6", "P 0"),
    ("uw_refill_part f", "P 952"),
    ("uw_refill_part quiet", "152"),
    ("uw_refill_moved f", "P 912"),
    ("uw_refill_moved quiet", "312"),
    ("cl_take f", "3"),
    ("rr_refmut old=9", "P 9 (false, Some(2))"),
    ("rr_refmut old=1", "1 (false, Some(2))"),
    ("rr_local", "P 92"),
    ("rr_vec_index", "P 92"),
    ("rr_struct_vec", "P 92"),
    ("rr_as_mut", "P 92"),
    ("rr_guard_vec", "P 9 [2]"),
    ("rr_holder", "P 9 (false, Some(2))"),
    ("rr_two_writes", "P 49 (true, Some(2))"),
    ("rr_part_ref", "P 92"),
    ("rr_two_guards", "P 9 (false, Some(2)) (true, Some(5))"),
    ("rr_live b=true", "P 0 (true, Some(9))"),
    ("rr_live b=false", "P 9 (true, Some(3))"),
    ("rr_live_local b=true", "P 12"),
    ("rr_live_local b=false", "12"),
    ("rr_nested", "P 9 1 (false, Some(2))"),
    ("rr_closure_in", "P 9 (false, Some(2))"),
    ("rr_writes_first", "P 9 (true, Some(2), 5)"),
    ("rr_loop", "P 19 (false, Some(2))"),
    ("rr_reborrows f", "P 9 (false, Some(2))"),
    ("rr_reborrows g", "P 92"),
    ("rr_lent", "P 9 (false, Some(2))"),
    ("rr_branch old=9 b=true", "P 9 (false, Some(2))"),
    ("rr_branch old=9 b=false", "P 9 (false, Some(2))"),
    ("rr_branch old=1 b=true", "1 (false, Some(2))"),
    ("rr_branch old=1 b=false", "1 (false, Some(2))"),
    ("rr_match k=0", "P 9 (false, Some(2))"),
    ("rr_match k=1", "P 9 (false, Some(2))"),
    ("rr_match k=2", "P 9 (false, Some(2))"),
    ("rr_rebind n=0", "P 9 (false, Some(2))"),
    ("rr_rebind n=2", "P 9 (false, Some(2))"),
    ("rr_reborrow_phi b=true", "P 9 (false, Some(2))"),
    ("rr_reborrow_phi b=false", "P 9 (false, Some(2))"),
    ("rr_branch_local b=true", "P 92"),
    ("rr_branch_local b=false", "P 92"),
    ("rr_param b=true", "P 95 (false, Some(2))"),
    ("rr_param b=false", "P 95 (false, Some(2))"),
    ("rr_lent_branch old=9 b=true", "P 9 (false, Some(2))"),
    ("rr_lent_branch old=9 b=false", "P 9 (false, Some(2))"),
    ("rr_lent_branch old=1 b=true", "1 (false, Some(2))"),
    ("rr_lent_branch old=1 b=false", "1 (false, Some(2))"),
    ("rr_two_guards_field2 old=9", "P 9 (true, 5, Some(2), 8) (4, Some(6))"),
    ("rr_two_guards_field2 old=1", "1 (true, 5, Some(2), 8) (4, Some(6))"),
    ("cl_shim f", "1"),
    ("cl_shim unwind", "P 13"),
    ("cl_shim forward", "1"),
    ("cl_twovals f", "12"),
    ("cl_twovals second", "21"),
    ("cl_ret f", "1"),
    ("cl_ret call", "12"),
    ("cl_hold f", "21"),
    ("cl_hold option", "12"),
    ("cl_hold option drop", "1"),
    ("cl_uncalled f", "1"),
    ("cl_uncalled called", "12"),
    ("cl_uncalled copy", "1"),
    ("cl_uncalled twice", "1"),
    ("cl_uncalled ext drop", "7"),
    ("cl_uncalled ext call", "7"),
    ("cl_nested f", "1"),
    ("uw_writer f n=0 cancel", "1329"),
    ("uw_writer f n=18446744073709551615 cancel", "P 129"),
    ("uw_writer f n=9223372036854775808 cancel", "1329"),
    ("uw_writer s n=0 cancel", "132"),
    ("uw_writer s n=18446744073709551615 cancel", "132"),
    ("uw_writer f n=0 end", "3129"),
    ("uw_writer f n=18446744073709551615 end", "P 129"),
    ("uw_writer f n=9223372036854775808 end", "P 1329"),
    ("uw_writer s n=0 end", "3125"),
    ("uw_writer s n=18446744073709551615 end", "P 3512"),
    ("uw_writer open pages=1", "87"),
    ("uw_writer open pages=18446744073709551615", "P 7"),
    ("uw_writer a n=0", "612"),
    ("uw_writer a n=18446744073709551615", "P 612"),
    ("uw_writer t n=0 m=0", "312"),
    ("uw_writer t n=18446744073709551615 m=0", "P 12"),
    ("uw_writer t n=0 m=18446744073709551615", "P 312"),
    ("uw_meta put n=0 c=0", "312749"),
    ("uw_meta put n=18446744073709551615 c=0", "P 43129"),
    ("uw_meta put n=0 c=2", "P 123749"),
    ("uw_meta remove n=0", "129"),
    ("uw_meta empty n=0", "59"),
    ("uw_meta remove n=18446744073709551615", "P 129"),
    ("uw_meta empty n=18446744073709551615", "P 59"),
    ("slice vec 12", "12"),
    ("slice vec 95", "P 95"),
    ("slice vec 59", "P 59"),
    ("slice array 12", "12"),
    ("slice array 95", "P 95"),
    ("slice deque 123", "123"),
    ("slice deque 956", "P 956"),
    ("slice deque 196", "P 196"),
    ("slice nested 123", "123"),
    ("slice struct 123", "123"),
    ("slice nested 956", "P 956"),
    ("slice struct 956", "P 956"),
    ("built to_vec 123", "123123"),
    ("built to_vec 195", "P 1195"),
    ("built to_vec 129", "P 12129"),
    ("built to_vec 912", "P 912"),
    ("built from_fn flag", "P 12"),
];

/// The values that tests/lean/lean_fnptr_*.lean and lean_carrier_struct.lean state of the
/// generated code, and those of two refused programs: make::<u8> and make::<u64> are two
/// functions of one pointer type, and down calls itself through a pointer.
#[test]
fn fn_pointer_values() {
    assert_eq!(lean_fnptr_field::f(), 210);
    assert_eq!(lean_fnptr_table::f(), 16);
    assert_eq!((lean_fnptr_closure::f(true), lean_fnptr_closure::f(false)), (13, 8));
    assert_eq!(lean_fnptr_core::f(), 2);
    assert_eq!((lean_fnptr_unseen::f(), lean_fnptr_unseen::g()), (3, 6));
    assert_eq!(lean_fnptr_cycle::f(), 11);
    assert_eq!(neg_fnptr_generic::f(), 11);
    assert_eq!(neg_fnptr_recurse::f(), 3);
    assert_eq!(lean_carrier_struct::f(), 9121);
}

/// The value that tests/lean/lean_hashmap_entry.lean states of the generated code: a std
/// HashMap through its entries, remove and get.
#[test]
fn hashmap_entry_value() {
    assert_eq!(lean_hashmap_entry::f(), 177074);
}

/// The row VecDeque::push_back of drops_gen.rs UNWIND_UNCHANGED: at its only panic, the
/// capacity overflow of a full deque, the deque is as before the call and push_back dropped the
/// value. A deque of a zero-sized type is full at usize::MAX elements without memory.
#[test]
fn push_back_unchanged_at_panic() {
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Z;
    impl Drop for Z {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    let mut v: Vec<Z> = Vec::new();
    // SAFETY: Z is zero-sized and has no fields, so every element is a valid Z and takes no
    // memory, and a Vec of a zero-sized type has capacity usize::MAX.
    unsafe { v.set_len(usize::MAX) };
    let mut d = std::collections::VecDeque::from(v);
    let r = catch_unwind(AssertUnwindSafe(|| d.push_back(Z)));
    assert!(r.is_err());
    assert_eq!((d.len(), d.capacity()), (usize::MAX, usize::MAX));
    assert_eq!(DROPS.load(Ordering::Relaxed), 1);
    // Dropping the deque would drop usize::MAX elements.
    std::mem::forget(d);
}

/// The row mem::take of drops_gen.rs UNWIND_UNCHANGED: its only panic is in T::default, which
/// runs before take writes dest, so at that panic dest holds its old value.
#[test]
fn take_unchanged_at_panic() {
    struct T(u8);
    impl Default for T {
        fn default() -> Self {
            panic!("default")
        }
    }
    let mut t = T(7);
    let r = catch_unwind(AssertUnwindSafe(|| std::mem::take(&mut t)));
    assert!(r.is_err());
    assert_eq!(t.0, 7);
}

/// The row VecDeque::push_front of drops_gen.rs UNWIND_UNCHANGED: at its only panic, the
/// capacity overflow of a full deque, the deque is as before the call and push_front dropped the
/// value. A deque of a zero-sized type is full at usize::MAX elements without memory.
#[test]
fn push_front_unchanged_at_panic() {
    static FRONT_DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Z;
    impl Drop for Z {
        fn drop(&mut self) {
            FRONT_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }
    let mut v: Vec<Z> = Vec::new();
    // SAFETY: Z is zero-sized and has no fields, so every element is a valid Z and takes no
    // memory, and a Vec of a zero-sized type has capacity usize::MAX.
    unsafe { v.set_len(usize::MAX) };
    let mut d = std::collections::VecDeque::from(v);
    let r = catch_unwind(AssertUnwindSafe(|| d.push_front(Z)));
    assert!(r.is_err());
    assert_eq!((d.len(), d.capacity()), (usize::MAX, usize::MAX));
    assert_eq!(FRONT_DROPS.load(Ordering::Relaxed), 1);
    // Dropping the deque would drop usize::MAX elements.
    std::mem::forget(d);
}

#[path = "../../inputs/rdx_uw_hook.rs"]
mod rdx_uw_hook;
#[path = "../../inputs/rdx_uw_hook2.rs"]
mod rdx_uw_hook2;

/// The log of a child run (hook_child), which its SIGABRT handler prints.
static CHILD_LOG: AtomicUsize = AtomicUsize::new(0);

extern "C" {
    fn signal(sig: core::ffi::c_int, handler: extern "C" fn(core::ffi::c_int)) -> usize;
    fn write(fd: core::ffi::c_int, buf: *const core::ffi::c_void, n: usize) -> isize;
    fn _exit(code: core::ffi::c_int) -> !;
}

/// Prints "LOG A <log>" when the child aborts and ends it, with calls that a signal handler may
/// make: the digits go to a buffer on the stack.
extern "C" fn print_at_abort(_: core::ffi::c_int) {
    let mut v = CHILD_LOG.load(Ordering::SeqCst);
    let mut buf = [0u8; 32];
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let head = b"LOG A ";
    // SAFETY: each write reads a live buffer of the given length, and _exit ends the process
    // without running anything else.
    unsafe {
        write(1, head.as_ptr().cast(), head.len());
        write(1, buf[i..].as_ptr().cast(), buf.len() - i);
        write(1, b"\n".as_ptr().cast(), 1);
        _exit(134);
    }
}

/// The cases whose panic may start in std's panic hook, by name.
fn hook_case(case: &str, l: &'static AtomicUsize) {
    use rdx_uw_hook::Mode as H;
    use rdx_uw_hook2::Mode as H2;
    match case {
        "hook plain" => {
            rdx_uw_hook::unwrap_case(l, H::Plain);
        }
        "hook local" => {
            rdx_uw_hook::unwrap_case(l, H::Local);
        }
        "hook callee" => {
            rdx_uw_hook::unwrap_case(l, H::Callee);
        }
        "hook parts" => {
            rdx_uw_hook::unwrap_case(l, H::Parts);
        }
        "hook fine" => {
            rdx_uw_hook::unwrap_case(l, H::Fine);
        }
        "hook outside" => {
            rdx_uw_hook::outside(l);
        }
        "hook2 nested" => {
            rdx_uw_hook2::unwrap_case(l, H2::Nested);
        }
        "hook2 lent" => {
            rdx_uw_hook2::unwrap_case(l, H2::Lent);
        }
        "hook2 dropboom" => {
            rdx_uw_hook2::unwrap_case(l, H2::DropBoom);
        }
        "hook2 vector" => {
            rdx_uw_hook2::unwrap_case(l, H2::Vector);
        }
        "hook2 expect" => {
            rdx_uw_hook2::expect_case(l, H2::Nested);
        }
        "hook2 outside nested" => {
            rdx_uw_hook2::outside(l, H2::Nested);
        }
        "hook2 outside lent" => {
            rdx_uw_hook2::outside(l, H2::Lent);
        }
        "hook2 outside dropboom" => {
            rdx_uw_hook2::outside(l, H2::DropBoom);
        }
        "hook2 outside vector" => {
            rdx_uw_hook2::outside(l, H2::Vector);
        }
        "slice vec 99" => rdx_slice_drop::vec_two(l, 9, 9),
        "slice array 99" => rdx_slice_drop::array_two(l, 9, 9),
        "slice deque 996" => rdx_slice_drop::deque_three(l, 9, 9, 6),
        "slice nested 996" => rdx_slice_drop::vec_nested(l, 9, 9, 6),
        "slice nested 959" => rdx_slice_drop::vec_nested(l, 9, 5, 9),
        "slice struct 959" => rdx_slice_drop::vec_in_struct(l, 9, 5, 9),
        _ => panic!("unknown case {case}"),
    }
}

/// The log of a case that may abort the process: a child process (this test binary, test
/// hook_child, the case in DROPLOGS_HOOK) runs it and prints its log at the abort or at its end.
/// A in front for an abort, P for a panic that escaped.
fn child(case: &str) -> String {
    let exe = std::env::current_exe().expect("test binary");
    let out = std::process::Command::new(exe)
        .args(["--exact", "hook_child", "--nocapture", "--test-threads=1"])
        .env("DROPLOGS_HOOK", case)
        .output()
        .expect("child");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    // libtest prints the name of the test on the line that the child's log ends.
    let line = text.lines().find_map(|l| l.split_once("LOG ").map(|p| p.1)).unwrap_or("none");
    let line = line.to_string();
    match line.split_once(' ') {
        Some(("R", v)) => v.to_string(),
        _ => line,
    }
}

/// The child of hook_logs: runs the case that DROPLOGS_HOOK names, and nothing without it.
#[test]
fn hook_child() {
    let Ok(case) = std::env::var("DROPLOGS_HOOK") else { return };
    // SAFETY: print_at_abort only writes to stdout and ends the process.
    unsafe { signal(6, print_at_abort) };
    std::panic::set_hook(Box::new(|_| {}));
    let r = catch_unwind(AssertUnwindSafe(|| hook_case(&case, &CHILD_LOG)));
    let v = CHILD_LOG.load(Ordering::SeqCst);
    println!("LOG {} {v}", if r.is_err() { "P" } else { "R" });
}

/// A panic that starts while std formats a panic message aborts the process before any
/// cleanup runs (std/src/panicking.rs panic_with_hook, MustAbort::PanicInHook): the cases of
/// rdx_uw_hook and rdx_uw_hook2, each in a child process, in the hook and outside it.
#[test]
fn hook_logs() {
    let expected = [
        ("hook plain", "A 8"),
        ("hook local", "A 8"),
        ("hook callee", "A 8"),
        ("hook parts", "A 83"),
        ("hook fine", "P 8621"),
        ("hook outside", "P 852"),
        ("hook2 nested", "A 87"),
        ("hook2 lent", "A 8"),
        ("hook2 dropboom", "A 83"),
        ("hook2 vector", "A 8"),
        ("hook2 expect", "A 87"),
        ("hook2 outside nested", "P 8754"),
        ("hook2 outside lent", "P 86"),
        ("hook2 outside dropboom", "P 839"),
        ("hook2 outside vector", "P 812"),
    ];
    for (case, want) in expected {
        assert_eq!((case, child(case).as_str()), (case, want));
    }
}

/// A panic that leaves the drop of an element while a Vec, an array or a VecDeque drops its
/// elements after an earlier panic aborts the process (core::panicking::panic_in_cleanup): the
/// cases of rdx_slice_drop, each in a child process.
#[test]
fn slice_drop_aborts() {
    let expected = [
        ("slice vec 99", "A 99"),
        ("slice array 99", "A 99"),
        ("slice deque 996", "A 99"),
        ("slice nested 996", "A 99"),
        ("slice nested 959", "A 959"),
        ("slice struct 959", "A 959"),
    ];
    for (case, want) in expected {
        assert_eq!((case, child(case).as_str()), (case, want));
    }
}

#[test]
fn logs() {
    let rows = rows();
    for (name, log) in &rows {
        println!("{name}: {log}");
    }
    assert_eq!(rows.len(), EXPECTED.len(), "rows");
    for ((name, log), (ename, elog)) in rows.iter().zip(EXPECTED) {
        assert_eq!((name.as_str(), log.as_str()), (*ename, *elog));
    }
}

/// The logs of the generated polls that the extractor refuses (tests/run.sh, neg_unwind): a call
/// that may change the poll's state by &mut before it panics (rdx_hb_neg*), and a view of the
/// state whose write-back waits across a panic site (rdx_hb_view_*). Each log is the state Rust's
/// owner drops. Where the call changes the state first, that is not the state from before the
/// call. rdx_hb_neg_unchecked, _getmut and _asmut change nothing first: refused all the same.
/// The closures of neg_cl_held_* own a value whose drop runs code, where a generic callee holds
/// the callable as a plain function: each log is the drop Rust runs. A drop and replace through
/// a reference whose old value panics leaves the new value behind the reference (rdx_rr_*): a
/// row of a cell adds what the cell holds after the run. The drop method of an enum that
/// replaces the part of a variant leaves the new part for the drop glue (rdx_uw_dropwrite_enum).
const REFUSED: &[(&str, &str)] = &[
    ("hb_neg", "1"),
    ("hb_neg_clear", "P 1279"),
    ("hb_neg_retain", "P 12379"),
    ("hb_neg_helper", "P 129"),
    ("hb_neg_trait", "P 129"),
    ("hb_view_call", "P 679"),
    ("hb_view_poll", "P 1279"),
    ("hb_view_assert", "P 679"),
    ("hb_view_nested", "P 679"),
    ("hb_view_helper", "P 679"),
    ("hb_neg_unchecked", "P 129"),
    ("hb_neg_getmut", "P 129"),
    ("hb_neg_asmut", "P 1259"),
    ("uw_rpit_data", "P 61"),
    ("uw_rpit_named", "P 91"),
    ("uw_rpit_dyn", "P 81"),
    ("argl_fnptr", "P 5"),
    ("argl_field", "P 5"),
    ("argl_ret", "P 5"),
    ("argl_option", "P 5"),
    ("argl_twice_root", "P 9"),
    ("argl_item", "P 5"),
    ("argl_borrow", "P 5"),
    ("argl_unselected", "P 5"),
    ("cl_box", "1"),
    ("cl_held_shim", "12"),
    ("cl_held_outer", "1"),
    ("cl_held_once", "12"),
    ("cl_held_drop", "1"),
    ("cl_held_bound", "1"),
    ("rr_whole old=9", "P 9 (true, Some(2))"),
    ("rr_whole old=1", "1 (true, Some(2))"),
    ("rr_closure", "P 9 (false, Some(2))"),
    ("rr_owners b=true", "P 952"),
    ("rr_owners b=false", "P 529"),
    ("uw_dropwrite_enum", "17"),
];

#[test]
fn refused_logs() {
    let m = Mode::End;
    let mut rows: Vec<(&str, String)> = vec![
        ("hb_neg", run(rdx_hb_neg::f, m)),
        ("hb_neg_clear", run(rdx_hb_neg_clear::f, m)),
        ("hb_neg_retain", run(rdx_hb_neg_retain::f, m)),
        ("hb_neg_helper", run(rdx_hb_neg_helper::f, m)),
        ("hb_neg_trait", run(rdx_hb_neg_trait::f, m)),
        ("hb_view_call", run(rdx_hb_view_call::f, m)),
        ("hb_view_poll", run(rdx_hb_view_poll::f, m)),
        ("hb_view_assert", run(rdx_hb_view_assert::f, m)),
        ("hb_view_nested", run(rdx_hb_view_nested::f, m)),
        ("hb_view_helper", run(rdx_hb_view_helper::f, m)),
        ("hb_neg_unchecked", run(rdx_hb_neg_unchecked::f, m)),
        ("hb_neg_getmut", run(rdx_hb_neg_getmut::f, m)),
        ("hb_neg_asmut", run(rdx_hb_neg_asmut::f, m)),
        ("uw_rpit_data", run(|l| rdx_uw_rpit_data::g(&rdx_uw_rpit_data::Dat, l, true), m)),
        ("uw_rpit_named", run(|l| rdx_uw_rpit_named::g(&rdx_uw_rpit_named::Named, l, true), m)),
        ("uw_rpit_dyn", run(|l| rdx_uw_rpit_dyn::g(&rdx_uw_rpit_dyn::Dyn, l, true), m)),
        ("argl_fnptr", sync(rdx_argl_fnptr::f)),
        ("argl_field", sync(rdx_argl_field::f)),
        ("argl_ret", sync(rdx_argl_ret::f)),
        ("argl_option", sync(rdx_argl_option::f)),
        ("argl_twice_root", sync(rdx_argl_twice_root::f)),
        ("argl_item", sync(rdx_argl_item::f)),
        ("argl_borrow", sync(|l| {
            rdx_argl_borrow::f(l);
        })),
        ("argl_unselected", sync(|l| {
            rdx_argl_unselected::f(l);
        })),
        ("cl_box", sync(|l| {
            neg_cl_box::f(l);
        })),
        ("cl_held_shim", sync(|l| assert_eq!(neg_cl_held_shim::f(l), 1))),
        ("cl_held_outer", sync(|l| assert_eq!(neg_cl_held_outer::f(l), 1))),
        ("cl_held_once", sync(|l| assert_eq!(neg_cl_held_once::f(l), 1))),
        ("cl_held_drop", sync(|l| assert_eq!(neg_cl_held_drop::f(l), 7))),
        ("cl_held_bound", sync(|l| assert_eq!(neg_cl_held_bound::f(l), 1))),
    ];
    use rdx_rr_whole as whole;
    for old in [9, 1] {
        let name = if old == 9 { "rr_whole old=9" } else { "rr_whole old=1" };
        rows.push((name, pair_cell(|log| whole::D { log, id: old }, false, whole::f, |d| d.id)));
    }
    use rdx_rr_closure as closure;
    let moved = pair_cell(|log| closure::D { log, id: 9 }, false, closure::f, |d| d.id);
    rows.push(("rr_closure", moved));
    // A drop and replace through a reference that control flow picks between two owners: the
    // new part lands in the owner the path taken borrowed.
    for b in [true, false] {
        let name = if b { "rr_owners b=true" } else { "rr_owners b=false" };
        rows.push((name, sync(|l| rdx_rr_owners::f(l, b))));
    }
    // A Drop impl of an enum whose drop method replaces the part of a variant: the part drops as
    // the method left it.
    rows.push(("uw_dropwrite_enum", sync(rdx_uw_dropwrite_enum::f)));
    for (name, log) in &rows {
        println!("{name}: {log}");
    }
    assert_eq!(rows.len(), REFUSED.len(), "rows");
    for ((name, log), (ename, elog)) in rows.iter().zip(REFUSED) {
        assert_eq!((*name, log.as_str()), (*ename, *elog));
    }
}

/// What a cell of a flag and an optional part holds, by the id of its part.
fn held<D>(c: &std::cell::RefCell<(bool, Option<D>)>, id: impl Fn(&D) -> usize) -> String {
    let v = c.borrow();
    format!("({}, {:?})", v.0, v.1.as_ref().map(id))
}

/// The log of a run of f on a value that init makes, as sync gives it, then the value after the
/// run, as show prints it. The value is leaked, so it never drops.
fn leaked<T: 'static>(
    init: impl FnOnce(&'static AtomicUsize) -> T,
    f: impl FnOnce(&'static T, &'static AtomicUsize),
    show: impl FnOnce(&T) -> String,
) -> String {
    let mut kept: Option<&'static T> = None;
    let log = sync(|l| {
        let t: &'static T = Box::leak(Box::new(init(l)));
        kept = Some(t);
        f(t, l);
    });
    format!("{log} {}", show(kept.expect("init ran")))
}

/// A run of f on a cell of the flag and the part that part makes, then what the cell holds.
fn pair_cell<D: 'static>(
    part: impl FnOnce(&'static AtomicUsize) -> D,
    flag: bool,
    f: impl FnOnce(&std::cell::RefCell<(bool, Option<D>)>, &'static AtomicUsize),
    id: impl Fn(&D) -> usize,
) -> String {
    leaked(|l| std::cell::RefCell::new((flag, Some(part(l)))), |c, l| f(c, l), |c| held(c, id))
}

/// The rows of rdx_rr_* in EXPECTED, all but rdx_rr_whole.
fn rr_rows() -> Vec<(&'static str, String)> {
    use std::cell::RefCell;
    use {rdx_rr_guard_vec as guard_vec, rdx_rr_live as live, rdx_rr_refmut as refmut};
    use {rdx_rr_holder as holder, rdx_rr_two_guards as two_guards, rdx_rr_two_writes as writes};
    use {rdx_rr_closure_in as closure, rdx_rr_nested as nested, rdx_rr_reborrows as reborrows};
    use rdx_rr_writes_first as first;
    let mut rows = vec![
        ("rr_refmut old=9", pair_cell(|log| refmut::D { log, id: 9 }, false, refmut::f, |d| d.id)),
        ("rr_refmut old=1", pair_cell(|log| refmut::D { log, id: 1 }, false, refmut::f, |d| d.id)),
        ("rr_local", sync(rdx_rr_local::f)),
        ("rr_vec_index", sync(rdx_rr_vec_index::f)),
        ("rr_struct_vec", sync(rdx_rr_struct_vec::f)),
        ("rr_as_mut", sync(rdx_rr_as_mut::f)),
        ("rr_guard_vec", leaked(
            |log| RefCell::new(vec![guard_vec::D { log, id: 9 }]),
            guard_vec::f,
            |c| format!("{:?}", c.borrow().iter().map(|d| d.id).collect::<Vec<_>>()),
        )),
        ("rr_holder", pair_cell(|log| holder::D { log, id: 9 }, false, holder::f, |d| d.id)),
        ("rr_two_writes", pair_cell(|log| writes::D { log, id: 4 }, false, writes::f, |d| d.id)),
        ("rr_part_ref", sync(rdx_rr_part_ref::f)),
        ("rr_two_guards", leaked(
            |log| {
                let c = RefCell::new((false, Some(two_guards::D { log, id: 9 })));
                (c, RefCell::new((false, Some(two_guards::D { log, id: 5 }))))
            },
            |cd, log| two_guards::f(&cd.0, &cd.1, log),
            |cd| format!("{} {}", held(&cd.0, |d| d.id), held(&cd.1, |d| d.id)),
        )),
        ("rr_live b=true", {
            pair_cell(|log| live::D { log, id: 9 }, false, |c, l| live::f(c, l, true), |d| d.id)
        }),
        ("rr_live b=false", {
            pair_cell(|log| live::D { log, id: 9 }, false, |c, l| live::f(c, l, false), |d| d.id)
        }),
        ("rr_live_local b=true", sync(|l| rdx_rr_live_local::f(l, true))),
        ("rr_live_local b=false", sync(|l| rdx_rr_live_local::f(l, false))),
        ("rr_nested", leaked(
            |log| {
                let inner = RefCell::new((false, Some(nested::D { log, id: 9 })));
                RefCell::new(nested::Outer { n: 0, inner })
            },
            nested::f,
            |c| format!("{} {}", c.borrow().n, held(&c.borrow().inner, |d| d.id)),
        )),
        ("rr_closure_in", pair_cell(|log| closure::D { log, id: 9 }, false, closure::f, |d| d.id)),
        ("rr_writes_first", leaked(
            |log| RefCell::new((false, Some(first::D { log, id: 9 }), 0)),
            first::f,
            |c| {
                let v = c.borrow();
                format!("({}, {:?}, {})", v.0, v.1.as_ref().map(|d| d.id), v.2)
            },
        )),
        ("rr_loop", {
            pair_cell(|log| rdx_rr_loop::D { log, id: 1 }, false, rdx_rr_loop::f, |d| d.id)
        }),
        ("rr_reborrows f", {
            pair_cell(|log| reborrows::D { log, id: 9 }, false, reborrows::f, |d| d.id)
        }),
        ("rr_reborrows g", sync(reborrows::g)),
        ("rr_lent", {
            pair_cell(|log| rdx_rr_lent::D { log, id: 9 }, false, rdx_rr_lent::f, |d| d.id)
        }),
    ];
    // Through a reference whose target control flow picks: the new part lands where the path
    // taken borrowed, and the owner drops it.
    use {rdx_rr_branch as branch, rdx_rr_match as arms, rdx_rr_rebind as rebind};
    use {rdx_rr_param as param, rdx_rr_reborrow_phi as phi};
    let names = ["rr_branch old=9 b=true", "rr_branch old=9 b=false"];
    let more = ["rr_branch old=1 b=true", "rr_branch old=1 b=false"];
    for (old, names) in [(9, names), (1, more)] {
        for (b, name) in [(true, names[0]), (false, names[1])] {
            let f = |c: &RefCell<_>, l| branch::f(c, b, l);
            rows.push((name, pair_cell(|log| branch::D { log, id: old }, false, f, |d| d.id)));
        }
    }
    for (k, name) in [(0, "rr_match k=0"), (1, "rr_match k=1"), (2, "rr_match k=2")] {
        let f = |c: &RefCell<_>, l| arms::f(c, k, l);
        rows.push((name, pair_cell(|log| arms::D { log, id: 9 }, false, f, |d| d.id)));
    }
    for (n, name) in [(0, "rr_rebind n=0"), (2, "rr_rebind n=2")] {
        let f = |c: &RefCell<_>, l| rebind::f(c, n, l);
        rows.push((name, pair_cell(|log| rebind::D { log, id: 9 }, false, f, |d| d.id)));
    }
    for (b, name) in [(true, "rr_reborrow_phi b=true"), (false, "rr_reborrow_phi b=false")] {
        let f = |c: &RefCell<_>, l| phi::f(c, b, l);
        rows.push((name, pair_cell(|log| phi::D { log, id: 9 }, false, f, |d| d.id)));
    }
    for (b, name) in [(true, "rr_branch_local b=true"), (false, "rr_branch_local b=false")] {
        rows.push((name, sync(|l| rdx_rr_branch_local::f(l, b))));
    }
    for (b, name) in [(true, "rr_param b=true"), (false, "rr_param b=false")] {
        let pair = leaked(
            |log| RefCell::new((false, Some(param::D { log, id: 9 }))),
            |c, l| param::f(&mut c.borrow_mut(), b, l),
            |c| held(c, |d| d.id),
        );
        rows.push((name, pair));
    }
    use rdx_rr_lent_branch as lent_branch;
    let names = ["rr_lent_branch old=9 b=true", "rr_lent_branch old=9 b=false"];
    let more = ["rr_lent_branch old=1 b=true", "rr_lent_branch old=1 b=false"];
    for (old, names) in [(9, names), (1, more)] {
        for (b, name) in [(true, names[0]), (false, names[1])] {
            let f = |c: &RefCell<_>, l| lent_branch::f(c, b, l);
            rows.push((name, pair_cell(|log| lent_branch::D { log, id: old }, false, f, |d| d.id)));
        }
    }
    // A guard through the DerefMut impl of a local type whose Target holds the part, while a
    // second guard is held: what each cell holds after the run.
    use rdx_rr_two_guards_field2 as field2;
    for (old, name) in [(9, "rr_two_guards_field2 old=9"), (1, "rr_two_guards_field2 old=1")] {
        let row = leaked(
            |log| {
                let leaf = field2::Leaf { tag: 0, slot: Some(field2::D { log, id: old }) };
                let inner = field2::Inner { flag: false, leaf };
                let pane = field2::Pane { inner, mark: field2::D { log, id: 8 } };
                (RefCell::new(pane), RefCell::new((0, Some(field2::D { log, id: 6 }))))
            },
            |cd, log| field2::f(&cd.0, &cd.1, log),
            |cd| {
                let (p, q) = (cd.0.borrow(), cd.1.borrow());
                let leaf = &p.inner.leaf;
                let slot = leaf.slot.as_ref().map(|d| d.id);
                let pair = (q.0, q.1.as_ref().map(|d| d.id));
                format!("({}, {}, {slot:?}, {}) {pair:?}", p.inner.flag, leaf.tag, p.mark.id)
            },
        );
        rows.push((name, row));
    }
    rows
}
