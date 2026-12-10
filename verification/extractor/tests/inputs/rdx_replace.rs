// Assignments that drop: an assignment to an initialized place drops the old value first, one
// to a place moved on one path drops it only on the other path (a flag), and a value moved
// into a callee that returns it is dropped by its new owner.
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

fn sink(_d: D) {}

fn pass(d: D) -> D {
    d
}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, give: bool, w: W) {
    let mut a = D { log, id: 1 };
    let mut b = D { log, id: 2 };
    if give {
        sink(b);
    }
    w.await;
    a = D { log, id: 3 };
    b = pass(D { log, id: 4 });
    let _ = (&a, &b);
}
