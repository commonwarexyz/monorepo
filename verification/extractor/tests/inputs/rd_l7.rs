// A destructor of the callee panics while the future is dropped. Rust goes on
// dropping the lender's values while it unwinds.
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

pub struct Boom;

impl Drop for Boom {
    fn drop(&mut self) {
        panic!();
    }
}

async fn inner<W: Future<Output = ()>>(_w_ref: &mut D, w: W) {
    let _b = Boom;
    w.await;
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let mut x = D { log, id: 1 };
    inner(&mut x, w).await;
}
