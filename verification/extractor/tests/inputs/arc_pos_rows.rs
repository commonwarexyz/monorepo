// The rows of a counted Arc and its Weak.
use std::sync::{Arc, Weak};
pub struct Guard(pub u64);
impl Drop for Guard {
    fn drop(&mut self) {}
}
pub fn f(x: u64) -> bool {
    let a = Arc::new(Guard(x));
    let w: Weak<Guard> = Arc::downgrade(&a);
    let b = w.upgrade();
    let e = Weak::<Guard>::new();
    let n = e.upgrade().is_none();
    match b {
        Some(b) => Arc::ptr_eq(&a, &b) && n,
        None => n,
    }
}
