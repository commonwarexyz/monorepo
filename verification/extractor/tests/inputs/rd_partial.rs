// A partially moved struct: its other fields are dropped one by one (an open drop), and with a
// move on one path only each field gets a flag of its own.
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
    if give {
        sink(p.y);
    }
    w.await;
}

/// The same in a synchronous function, with an unconditional move of z as well.
pub fn g(log: &'static AtomicUsize, give: bool) {
    let p = P { x: D { log, id: 1 }, y: D { log, id: 2 }, z: D { log, id: 3 } };
    sink(p.z);
    if give {
        sink(p.y);
    }
}
