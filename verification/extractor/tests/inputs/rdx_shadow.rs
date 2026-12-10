// Shadowed bindings: a shadowed value stays alive, unnamed, until the end of its scope, and a
// shadowing binding that moves the shadowed one owns it.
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

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, w: W) {
    let x = D { log, id: 1 };
    let x = (x, D { log, id: 2 });
    let y = D { log, id: 3 };
    let _y = y;
    let y = D { log, id: 4 };
    w.await;
    drop(x);
    let _ = y;
}
