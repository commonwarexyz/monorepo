// Callables that take the drops of their caller's unwind edge as lent over their &mut arguments
// (fnstate.rs arg_lent): the callable parameter of a lent giver, and the closures its callers hand
// there, which run those drops at their own unwind edges on the arguments as they left them.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its id to the log, one decimal digit per drop: the log v becomes
/// 10 v + id.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
    }
}

/// The shape of utils Cached::take: a guard (1), a value (2), and a callable that may change the
/// value. A panic of the call drops the value as the call left it, then the guard.
pub fn reset_slot<F: FnOnce(&mut D) -> usize>(log: &'static AtomicUsize, reset: F) -> usize {
    let _g = D { log, id: 1 };
    let mut v = D { log, id: 2 };
    reset(&mut v)
}

/// The callable changes the value, then panics: the value drops with id 5, then the guard. P 51.
pub fn f(log: &'static AtomicUsize) -> usize {
    reset_slot(log, |d| {
        d.id = 5;
        panic!("boom")
    })
}

/// The callable panics before any change. P 21.
pub fn p_keep(log: &'static AtomicUsize) -> usize {
    reset_slot(log, |d| {
        if d.id == 2 {
            panic!("boom")
        }
        0
    })
}

/// The callable changes the value and returns: the value drops with id 7, then the guard. 71.
pub fn p_ok(log: &'static AtomicUsize) -> usize {
    reset_slot(log, |d| {
        d.id = 7;
        d.id
    })
}

/// A closure that owns a guard (4): the call uses the closure up, so the guard drops in the call,
/// then the value with id 5, then the guard of reset_slot. P 451.
pub fn p_owned(log: &'static AtomicUsize) -> usize {
    let g = D { log, id: 4 };
    reset_slot(log, move |d| {
        let _r = &g;
        d.id = 5;
        panic!("boom")
    })
}

/// A lent giver that hands its callable on to another one: the drops of reset_slot run where the
/// callable panics, then this frame's guard (3). P 513.
pub fn pass_on<F: FnOnce(&mut D) -> usize>(log: &'static AtomicUsize, reset: F) -> usize {
    let _h = D { log, id: 3 };
    reset_slot(log, reset)
}

pub fn p_pass(log: &'static AtomicUsize) -> usize {
    pass_on(log, |d| {
        d.id = 5;
        panic!("boom")
    })
}

/// Two values the callable borrows by &mut: b (2) drops before a (1), each as the call left it.
/// P 86.
pub fn pair<F: FnOnce(&mut D, &mut D)>(log: &'static AtomicUsize, f: F) {
    let mut a = D { log, id: 1 };
    let mut b = D { log, id: 2 };
    f(&mut a, &mut b)
}

pub fn p_two(log: &'static AtomicUsize) {
    pair(log, |a, b| {
        a.id = 6;
        b.id = 8;
        panic!("boom")
    })
}

/// A callable called twice: the first call changes the value to 3, the second to 9 and panics,
/// so the value drops with id 9, then the callable, which owns nothing. P 9.
pub fn twice<F: FnMut(&mut D)>(log: &'static AtomicUsize, mut f: F) {
    let mut v = D { log, id: 2 };
    f(&mut v);
    f(&mut v)
}

pub fn p_twice(log: &'static AtomicUsize) {
    twice(log, |d| {
        if d.id == 2 {
            d.id = 3
        } else {
            d.id = 9;
            panic!("boom")
        }
    })
}
