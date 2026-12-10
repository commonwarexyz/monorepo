// A body relends a sub-slice of the slice it borrows (&mut buf[1..]): the drops of its lender
// read the vector as the write-back of the sub-slice leaves it.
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

async fn inner<W: Future<Output = ()>>(x: &mut [Option<D>], w: W) {
    let _t = x[0].take();
    w.await;
}

async fn mid<W: Future<Output = ()>>(buf: &mut [Option<D>], w: W) {
    inner(&mut buf[1..], w).await;
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let mut v: Vec<Option<D>> = Vec::new();
    v.push(Some(D { log, id: 1 }));
    v.push(Some(D { log, id: 2 }));
    v.push(Some(D { log, id: 3 }));
    let _g = D { log, id: 4 };
    mid(&mut v, w).await;
}
