// An async body panics after an await: the unwind of the poll drops what the frame owns. The
// awaited future of g panics inside its own poll: its frame drops first, then f's.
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

fn boom() {
    panic!("boom");
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let _a = D { log, id: 1 };
    w.await;
    let _b = D { log, id: 2 };
    boom();
}

async fn inner<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let _c = D { log, id: 3 };
    w.await;
    boom();
}

pub async fn g<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let _a = D { log, id: 1 };
    inner(log, w).await;
}
