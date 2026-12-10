// A closure that pushes into its caller's vector, given to a model of a dependency
// (Option::map): the model takes no drops of its caller, so the caller's drop of the vector
// would see it as it was before the call.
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

pub fn f(log: &'static AtomicUsize) -> Option<u64> {
    let mut v = Vec::new();
    v.push(D { log, id: 2 });
    Some(1u64).map(|x| {
        v.push(D { log, id: 3 });
        if x == 1 {
            panic!("boom")
        }
        x
    })
}
