// A panic that starts while std formats a panic message aborts the process at once: std's panic
// handler formats the message in the panic hook, and a panic there finds the hook running
// (std/src/panicking.rs panic_with_hook, MustAbort::PanicInHook). No cleanup of any frame runs,
// neither of the frames inside the formatting nor of the frames around it. The Debug of the
// error of a failed unwrap runs in the hook.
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

/// A value of two parts that drop in order.
pub struct Two {
    pub a: D,
    pub b: D,
}

fn helper(log: &'static AtomicUsize) {
    let _h = D { log, id: 7 };
    panic!("helper");
}

/// What the Debug of a Loud does after it logged 8.
pub enum Mode {
    /// It panics.
    Plain,
    /// It owns a D (5) and panics.
    Local,
    /// It calls a function that owns a D (7) and panics.
    Callee,
    /// It drops a Two whose first part (3) panics in its drop.
    Parts,
    /// It owns a D (6) and returns.
    Fine,
}

pub struct Loud {
    pub log: &'static AtomicUsize,
    pub mode: Mode,
    pub guard: D,
}

impl fmt::Debug for Loud {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + 8, Ordering::Relaxed);
        match self.mode {
            Mode::Plain => panic!("fmt"),
            Mode::Local => {
                let _g = D { log: self.log, id: 5 };
                panic!("fmt");
            }
            Mode::Callee => {
                helper(self.log);
                Ok(())
            }
            Mode::Parts => {
                let t = Two { a: D { log: self.log, id: 3 }, b: D { log: self.log, id: 4 } };
                drop(t);
                Ok(())
            }
            Mode::Fine => {
                let _g = D { log: self.log, id: 6 };
                f.write_str("x")
            }
        }
    }
}

/// Err(Loud).unwrap() in a frame that owns a D (1); the Loud owns a D (2).
pub fn unwrap_case(log: &'static AtomicUsize, mode: Mode) -> u8 {
    let _outer = D { log, id: 1 };
    let r: Result<u8, Loud> = Err(Loud { log, mode, guard: D { log, id: 2 } });
    r.unwrap()
}

/// The Debug of a Loud that owns a D and panics, outside a panic hook: its unwind runs its
/// cleanups, then the frame's.
pub fn outside(log: &'static AtomicUsize) -> usize {
    let x = Loud { log, mode: Mode::Local, guard: D { log, id: 2 } };
    let s = format!("{:?}", x);
    drop(s);
    0
}

pub fn f() {}
