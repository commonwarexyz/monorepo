// <[T]>::to_vec at a type whose clone panics and whose drop runs code: Rust drops the clones made
// so far when a clone panics, which a model without a destructor of T cannot run.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct C {
    pub log: &'static AtomicUsize,
    pub id: usize,
}

impl Clone for C {
    fn clone(&self) -> Self {
        if self.id == 9 {
            panic!("clone boom")
        }
        C {
            log: self.log,
            id: self.id,
        }
    }
}

impl Drop for C {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
    }
}

pub fn f(s: &[C]) -> Vec<C> {
    s.to_vec()
}
