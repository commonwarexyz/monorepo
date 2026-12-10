// A closure in a field of a generic struct and in an Option drops with its holder.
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

pub struct Hold<F> {
    pub f: F,
    pub tag: usize,
}

/// Called through the field by reference, then dropped with the struct after e. 21, returns 8.
pub fn f(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    let h = Hold {
        f: move || {
            let r = &d;
            r.id
        },
        tag: 7,
    };
    let _e = D { log, id: 2 };
    (h.f)() + h.tag
}

/// Taken out of the Option and called: the call drops d, then e drops. 12, returns 1.
pub fn p_option(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    let o = Some(move || {
        let x = d;
        x.id
    });
    let _e = D { log, id: 2 };
    match o {
        Some(k) => k(),
        None => 0,
    }
}

/// The Option dropped with its closure uncalled. 1.
pub fn p_option_drop(log: &'static AtomicUsize) -> usize {
    let d = D { log, id: 1 };
    let _o = Some(move || {
        let x = d;
        x.id
    });
    0
}
