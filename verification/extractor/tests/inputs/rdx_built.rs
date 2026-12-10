// Values that a std function makes by code of its caller and still holds when that code panics.
// <[T]>::to_vec clones the elements in order, and when a clone panics its DropGuard drops the
// clones made so far. core::array::from_fn calls the closure at each index, and when the closure
// panics the Guard of try_from_fn_erased drops the elements made so far, then the closure drops.
use core::sync::atomic::{AtomicUsize, Ordering};

/// Appends id to the log as one decimal digit: the log v becomes 10 v + id.
fn note(log: &AtomicUsize, id: usize) {
    let v = log.load(Ordering::Relaxed);
    log.fetch_add(v * 9 + id, Ordering::Relaxed);
}

/// A value whose clone panics when its id is 9 and whose drop logs its id.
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
        note(self.log, self.id);
    }
}

/// The clones of a slice.
pub fn f(s: &[C]) -> Vec<C> {
    s.to_vec()
}

/// f of [a, b, c]: the clones drop at the end of the run, then the originals.
pub fn to_vec_three(log: &'static AtomicUsize, a: usize, b: usize, c: usize) {
    let s = [C { log, id: a }, C { log, id: b }, C { log, id: c }];
    let _v = f(&s);
}

/// A value whose drop logs its id.
pub struct D<'a> {
    pub log: &'a AtomicUsize,
    pub id: usize,
}

impl Drop for D<'_> {
    fn drop(&mut self) {
        note(self.log, self.id);
    }
}

/// An array of three values made by a closure that counts its calls in flag and panics at
/// index 2.
pub fn g<'a>(log: &'a AtomicUsize, flag: &mut usize) -> [D<'a>; 3] {
    core::array::from_fn(|i| {
        *flag += 1;
        if i == 2 {
            panic!("boom");
        }
        D { log, id: i + 1 }
    })
}

/// g with a count that starts at 0.
pub fn from_fn_flag(log: &'static AtomicUsize) {
    let mut flag = 0;
    let _a = g(log, &mut flag);
}
