// An Arc that does not count is its content in Lean, so the drop of the clone b would run
// Bomb::drop while a still holds the content, where Rust runs nothing.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

pub struct Bomb(pub AtomicUsize);

impl Drop for Bomb {
    fn drop(&mut self) {
        let _ = self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn f(a: Arc<Bomb>) -> Arc<Bomb> {
    let b = a.clone();
    drop(b);
    a
}
