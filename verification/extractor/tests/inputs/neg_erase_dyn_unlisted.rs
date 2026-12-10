// An erased call takes a trait object of an erased trait. The concrete type behind it is
// unknown, and the impl here has an effect, so the erase entry of the trait is not enough.
use std::sync::atomic::{AtomicUsize, Ordering};

pub trait MyErased {
    fn ping(&self);
}

pub struct Bomb(pub AtomicUsize);

impl MyErased for Bomb {
    fn ping(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn erased_sink(x: &dyn MyErased) {
    x.ping();
}

pub fn f(b: &Bomb) {
    erased_sink(b);
}
