// A call panics after a part of a pair was moved: the unwind drops the other part only.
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

fn boom() {
    panic!("boom");
}

pub fn f(log: &'static AtomicUsize) {
    let t = (D { log, id: 1 }, D { log, id: 2 });
    sink(t.0);
    boom();
}
