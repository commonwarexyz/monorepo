// Two values whose drop runs code are held across an await. A drop of the future there drops
// them as Rust does: the one declared last first.
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct Bomb(pub AtomicUsize, pub usize);

impl Drop for Bomb {
    // The first drop adds the number of its bomb, a later one adds 10.
    fn drop(&mut self) {
        if self.0.load(Ordering::Relaxed) == 0 {
            self.0.fetch_add(self.1, Ordering::Relaxed);
        } else {
            self.0.fetch_add(10, Ordering::Relaxed);
        }
    }
}

pub async fn f<F: core::future::Future<Output = ()>>(c: AtomicUsize, d: AtomicUsize, other: F) {
    let _a = Bomb(c, 1);
    let _b = Bomb(d, 2);
    other.await;
}
