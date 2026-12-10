// An async block that captures one value by move and leaves another: the left one drops when
// the function returns, the captured one when the future drops, after the locals of the block.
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

pub fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) -> impl Future<Output = ()> {
    let a = D { log, id: 1 };
    let _b = D { log, id: 2 };
    async move {
        let _c = D { log, id: 3 };
        w.await;
        drop(a);
    }
}
