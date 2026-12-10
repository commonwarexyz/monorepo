// Destructors that read and write through borrowed fields: R reads the number of the D it
// borrows, M adds one to the number of the D it borrows mutably. Each drops before the value
// it borrows, and the D logs the number M left.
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

/// Logs 5 plus the number of the D it borrows.
pub struct R<'a> {
    pub d: &'a D,
}

impl Drop for R<'_> {
    fn drop(&mut self) {
        let v = self.d.log.load(Ordering::Relaxed);
        self.d.log.fetch_add(v * 9 + 5 + self.d.id, Ordering::Relaxed);
    }
}

/// Adds one to the number of the D it borrows.
pub struct Mx<'a> {
    pub d: &'a mut D,
}

impl Drop for Mx<'_> {
    fn drop(&mut self) {
        self.d.id += 1;
    }
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let a = D { log, id: 1 };
    let _r = R { d: &a };
    let mut b = D { log, id: 2 };
    let _m = Mx { d: &mut b };
    w.await;
}
