// A body re-points the slice it borrows into itself (buf = &mut buf[1..]) and then waits: the
// drops of its lender read the vector through the window the body holds.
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

async fn g<W: Future<Output = ()>>(mut buf: &mut [Option<D>], w: W) {
    let _t = buf[0].take();
    buf = &mut buf[1..];
    let _u = buf[0].take();
    w.await;
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let mut v: Vec<Option<D>> = Vec::new();
    v.push(Some(D { log, id: 1 }));
    v.push(Some(D { log, id: 2 }));
    v.push(Some(D { log, id: 3 }));
    g(&mut v, w).await;
}
