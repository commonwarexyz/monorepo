// Partial moves out of a struct and a tuple on one path: what stays drops field by field, in
// order, each part with a flag of its own.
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

pub struct P {
    pub x: D,
    pub y: D,
    pub z: D,
}

fn sink(_d: D) {}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, give: bool, w: W) {
    let p = P { x: D { log, id: 1 }, y: D { log, id: 2 }, z: D { log, id: 3 } };
    let t = (D { log, id: 4 }, D { log, id: 5 });
    if give {
        sink(p.x);
        sink(t.1);
    }
    w.await;
}
