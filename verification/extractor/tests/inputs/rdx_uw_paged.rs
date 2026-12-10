// The shapes of the paged buffer under unwind edges (runtime/src/utils/buffer/paged), each a
// callee that takes its caller's drops as lent: a check before the write (put_slice), a write in
// two frames (append, then retire_tail), a write then an assert (drain_full_pages), and an
// out-parameter that receives values before a panic (append_full_pages). Each unwind drops the
// values as the callee left them.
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

/// The tail of a tip: the value written last.
pub struct Tail {
    pub d: D,
}

/// The check comes before the write, as in IoBufMut::put_slice.
fn put(t: &mut Tail, id: usize, fail: bool) {
    if fail {
        panic!("advance");
    }
    t.d = D { log: t.d.log, id };
}

/// Two writes into a local tail, the second may fail at its check: P 129, or 1239 at the end.
pub fn f(log: &'static AtomicUsize, fail: bool) {
    let _g = D { log, id: 9 };
    let mut t = Tail { d: D { log, id: 1 } };
    put(&mut t, 2, false);
    put(&mut t, 3, fail);
}

/// A tip with a tail and a retired prefix.
pub struct Tip {
    pub tail: D,
    pub prefix: D,
}

/// Writes the prefix, then panics.
fn retire(t: &mut Tip) {
    t.prefix = D { log: t.prefix.log, id: 3 };
    panic!("retire");
}

/// Writes the tail, then hands the tip to retire.
fn append(t: &mut Tip) {
    t.tail = D { log: t.tail.log, id: 4 };
    retire(t);
}

/// Two frames between the writes and the owner: P 1243.
pub fn b(log: &'static AtomicUsize) {
    let mut t = Tip { tail: D { log, id: 1 }, prefix: D { log, id: 2 } };
    append(&mut t);
}

/// A write, then an assert that fails when keep is false.
fn drain(t: &mut Tip, keep: bool) {
    t.tail = D { log: t.tail.log, id: 5 };
    assert!(keep, "drain");
}

/// P 1352 when the assert fails, and 1352 at the end of the scope otherwise (the same drops).
pub fn c(log: &'static AtomicUsize, keep: bool) {
    let mut t = Tip { tail: D { log, id: 1 }, prefix: D { log, id: 2 } };
    let _h = D { log, id: 3 };
    drain(&mut t, keep);
}

/// Pushes two values into the caller's vector, then panics.
fn fill(out: &mut Vec<D>, log: &'static AtomicUsize) {
    out.push(D { log, id: 5 });
    out.push(D { log, id: 6 });
    panic!("fill");
}

/// The vector drops with the values fill pushed: P 156.
pub fn e(log: &'static AtomicUsize) {
    let mut out = Vec::new();
    out.push(D { log, id: 1 });
    fill(&mut out, log);
}
