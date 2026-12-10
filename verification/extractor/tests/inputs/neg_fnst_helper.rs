// A closure that pushes into its caller's vector, given to a helper that is no root: the helper
// takes no drops of its caller over its callable, so the caller's drop of the vector would
// see it as it was before the call.
use core::sync::atomic::{AtomicUsize, Ordering};

/// A value whose drop appends its number to the log.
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

fn helper<F: FnMut() -> u64>(mut g: F) -> u64 {
    g()
}

pub fn f(log: &'static AtomicUsize) -> u64 {
    let mut v = Vec::new();
    v.push(D { log, id: 2 });
    helper(|| {
        v.push(D { log, id: 3 });
        panic!("boom")
    })
}
