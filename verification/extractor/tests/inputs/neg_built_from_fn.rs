// core::array::from_fn at a type whose drop runs code, with a closure that panics: Rust drops the
// elements made so far, which a model without a destructor of T cannot run.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct D<'a> {
    pub log: &'a AtomicUsize,
    pub id: usize,
}

impl Drop for D<'_> {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
    }
}

pub fn f<'a>(log: &'a AtomicUsize, flag: &mut usize) -> [D<'a>; 3] {
    core::array::from_fn(|i| {
        *flag += 1;
        if i == 2 {
            panic!("boom");
        }
        D { log, id: i + 1 }
    })
}
