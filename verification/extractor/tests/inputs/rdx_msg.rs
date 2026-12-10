// Panics whose message formats a value. Rust formats the message once, before the unwind
// starts, so the Debug and Display of the values run first and their effects show.
use core::fmt;
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose Debug and Display append id to the log (the log v becomes 10 v + id), then
/// write a letter. With fail set they return Err after the log.
pub struct E {
    pub log: &'static AtomicUsize,
    pub id: usize,
    pub fail: bool,
}

impl E {
    fn note(&self) -> fmt::Result {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.fail {
            return Err(fmt::Error);
        }
        Ok(())
    }
}

impl fmt::Debug for E {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.note()?;
        f.write_str("E")
    }
}

impl fmt::Display for E {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.note()?;
        f.write_str("e")
    }
}

impl PartialEq for E {
    fn eq(&self, other: &E) -> bool {
        self.id == other.id
    }
}

fn e(log: &'static AtomicUsize, id: usize, fail: bool) -> E {
    E { log, id, fail }
}

fn show<T: fmt::Debug>(x: T) {
    panic!("{x:?}");
}

/// Case k: 0 panic! with a Debug, 1 assert_eq! (the Debug of left, then of right), 2 assert_ne!
/// with a message (its Display first, then left, then right), 3 panic! in a generic function,
/// 4 a Debug that returns Err before the next argument, 5 assert! with a Display, 6 panic! with
/// an integer only (a plain panic).
pub fn f(log: &'static AtomicUsize, k: usize) {
    match k {
        0 => {
            let a = e(log, 1, false);
            panic!("{a:?}");
        }
        1 => {
            let a = e(log, 1, false);
            let b = e(log, 2, false);
            assert_eq!(a, b);
        }
        2 => {
            let a = e(log, 1, false);
            let b = e(log, 1, false);
            let c = e(log, 3, false);
            assert_ne!(a, b, "{c}");
        }
        3 => show(e(log, 1, false)),
        4 => {
            let a = e(log, 1, true);
            let b = e(log, 2, false);
            panic!("{a:?} {b:?}");
        }
        5 => {
            let a = e(log, 5, false);
            assert!(log.load(Ordering::Relaxed) == 9, "{a}");
        }
        _ => panic!("{}", log.load(Ordering::Relaxed) + 7),
    }
}
