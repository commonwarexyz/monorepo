// The FnOnce call of a callable whose call borrows it is Rust's shim: the call, then the drop of
// the callable, also while a panic of the call unwinds (Std/FnState.lean Callable.shim).
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its id to the log: the log v becomes 10 v + id.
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

pub fn call_once<F: FnOnce() -> usize>(f: F) -> usize {
    f()
}

pub fn guard_call<F: FnOnce() -> usize>(log: &'static AtomicUsize, f: F) -> usize {
    let _g = D { log, id: 3 };
    f()
}

/// A callable bounded by Fn, handed on to an FnOnce parameter.
pub fn outer<F: Fn() -> usize>(f: F) -> usize {
    call_once(f)
}

/// An Fn closure that owns d, called by reference, then used up by call_once: the shim drops it
/// after that call. 1, returns 2.
pub fn f(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    let c = move || {
        let r = &d;
        r.id
    };
    let a = c();
    a + call_once(c)
}

/// Its call panics: the shim drops d, then the guard of guard_call. P 13.
pub fn p_unwind(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    let c = move || {
        let r = &d;
        if r.id == 1 {
            panic!("boom")
        }
        r.id
    };
    guard_call(log, c)
}

/// A callable of the caller bounded by Fn, handed to an FnOnce parameter: the shim. 1, returns 1.
pub fn p_forward(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    outer(move || {
        let r = &d;
        r.id
    })
}
