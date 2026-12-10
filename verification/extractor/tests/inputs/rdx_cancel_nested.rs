// A future dropped while three nested async fns wait: each frame drops its own locals, the
// innermost first. Run to its end, each frame drops its locals in reverse order of declaration.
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

async fn leaf<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let _a = D { log, id: 1 };
    w.await;
    let _b = D { log, id: 2 };
}

async fn mid<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let _c = D { log, id: 3 };
    leaf(log, w).await;
    let _d = D { log, id: 4 };
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let _e = D { log, id: 5 };
    mid(log, w).await;
}
