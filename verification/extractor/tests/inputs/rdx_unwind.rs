// A destructor that panics. Dropped while it waits, the future runs every other drop of its
// frame after the panic (the unwind edges of the drop). Run to its end, the panic of the
// destructor at the end of the scope unwinds and drops the locals declared before it.
use core::future::Future;
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id.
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

/// Logs its number, then panics.
pub struct Boom {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for Boom {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        panic!("boom");
    }
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let _a = D { log, id: 1 };
    let _b = Boom { log, id: 2 };
    let _c = D { log, id: 3 };
    w.await;
}

/// The same in a synchronous function: the panic of _b unwinds and drops _a.
pub fn g(log: &'static AtomicUsize) {
    let _a = D { log, id: 1 };
    let _b = Boom { log, id: 2 };
    let _c = D { log, id: 3 };
}
