// More programs whose panic starts while std formats a panic message: the panic aborts before
// any cleanup runs (std/src/panicking.rs panic_with_hook, MustAbort::PanicInHook), whatever the
// cleanup is: a value of a nested Debug's frame, a value a callee was lent, a value of the frame
// whose drop panicked, a vector of values. Result::expect formats as unwrap does.
use core::sync::atomic::{AtomicUsize, Ordering};
use std::fmt;

/// A value whose drop appends its number to the log: the log v becomes 10 v + id. The drop of
/// number 3 panics after it logged.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.id == 3 {
            panic!("bomb");
        }
    }
}

fn note(log: &'static AtomicUsize, id: usize) {
    let v = log.load(Ordering::Relaxed);
    log.fetch_add(v * 9 + id, Ordering::Relaxed);
}

/// A value whose Debug logs 7, owns a D (5) and panics. It holds a D (4).
pub struct Inner {
    pub log: &'static AtomicUsize,
    pub d: D,
}

impl fmt::Debug for Inner {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        note(self.log, 7);
        let _g = D { log: self.log, id: 5 };
        panic!("inner");
    }
}

/// Writes id 6 into the value it borrows, then panics: the value comes back with id 6 at the
/// panic, and the caller's unwind drops it as such.
fn put(s: &mut D) {
    s.id = 6;
    panic!("put");
}

fn two(log: &'static AtomicUsize) -> Vec<D> {
    let mut v = Vec::new();
    v.push(D { log, id: 1 });
    v.push(D { log, id: 2 });
    v
}

/// What the Debug of a Loud does after it logged 8.
pub enum Mode {
    /// It formats an Inner (4), whose Debug logs 7, owns a D (5) and panics.
    Nested,
    /// It owns a D (9) and lends it to put, which writes it and panics.
    Lent,
    /// It owns a D (9) and drops a D (3) whose drop panics.
    DropBoom,
    /// It owns a vector of two D (1, 2) and panics.
    Vector,
}

pub struct Loud {
    pub log: &'static AtomicUsize,
    pub mode: Mode,
}

impl fmt::Debug for Loud {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        note(self.log, 8);
        match self.mode {
            Mode::Nested => {
                let inner = Inner { log: self.log, d: D { log: self.log, id: 4 } };
                fmt::Debug::fmt(&inner, f)
            }
            Mode::Lent => {
                let mut s = D { log: self.log, id: 9 };
                put(&mut s);
                Ok(())
            }
            Mode::DropBoom => {
                let _keep = D { log: self.log, id: 9 };
                drop(D { log: self.log, id: 3 });
                Ok(())
            }
            Mode::Vector => {
                let _v = two(self.log);
                panic!("vector");
            }
        }
    }
}

/// Err(Loud).unwrap() in a frame that owns a D (1).
pub fn unwrap_case(log: &'static AtomicUsize, mode: Mode) -> u8 {
    let _outer = D { log, id: 1 };
    let r: Result<u8, Loud> = Err(Loud { log, mode });
    r.unwrap()
}

/// Err(Loud).expect("m") in a frame that owns a D (1).
pub fn expect_case(log: &'static AtomicUsize, mode: Mode) -> u8 {
    let _outer = D { log, id: 1 };
    let r: Result<u8, Loud> = Err(Loud { log, mode });
    r.expect("m")
}

/// The same Debug outside a panic hook: its unwind runs its cleanups.
pub fn outside(log: &'static AtomicUsize, mode: Mode) -> usize {
    let x = Loud { log, mode };
    let s = format!("{:?}", x);
    drop(s);
    0
}

pub fn f() {}
