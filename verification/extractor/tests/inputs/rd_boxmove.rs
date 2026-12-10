// A field moved out of a Box: the drop of the Box drops the fields left and frees the box.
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

pub struct In {
    pub a: D,
    pub b: D,
}

fn sink(_d: D) {}

pub async fn f<W: Future<Output = ()>>(log: &'static AtomicUsize, give: bool, w: W) {
    let bx = Box::new(In { a: D { log, id: 1 }, b: D { log, id: 2 } });
    if give {
        sink(bx.a);
    }
    w.await;
}

/// The same in a synchronous function.
pub fn g(log: &'static AtomicUsize, give: bool) {
    let bx = Box::new(In { a: D { log, id: 1 }, b: D { log, id: 2 } });
    if give {
        sink(bx.a);
    }
}
