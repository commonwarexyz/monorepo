// A drop and replace through a reference that control flow picks between two owners, whose old
// value panics when it drops: Rust moves the new value into the owner the branch borrowed.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its id to the log: the log v becomes 10 v + id. The one with id 9
/// panics after that.
pub struct D {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Drop for D {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.id == 9 {
            panic!("boom")
        }
    }
}

/// The branch picks x or y. Taken (old 9 in x): the new part lands in x, y drops 5, then x
/// drops 2. P 952.
pub fn f(log: &'static AtomicUsize, branch: bool) {
    let mut x = (false, Some(D { log, id: 9 }));
    let mut y = (false, Some(D { log, id: 5 }));
    let r = if branch { &mut x.1 } else { &mut y.1 };
    *r = Some(D { log, id: 2 });
}
