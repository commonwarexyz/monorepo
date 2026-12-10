// The erased trait is listed under erased_objects, but it has a supertrait that is not
// erased: code that gets the object can call that one.
use core::sync::atomic::{AtomicUsize, Ordering};

pub trait RealMut {
    fn bump(&self);
}

pub trait MyErased: RealMut {}

pub struct Bomb(pub AtomicUsize);

impl RealMut for Bomb {
    fn bump(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl MyErased for Bomb {}

pub fn erased_sink(x: &dyn MyErased) {
    x.bump();
}

pub fn f(b: &Bomb) {
    erased_sink(b);
}
