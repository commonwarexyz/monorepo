// A boxed async block unsized to dyn Future is a stored future: data of its code and its
// captures. f makes two, drops one before its first poll and awaits the other. Each captures a
// Bomb that adds its weight to the counter when dropped.
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};

pub struct Bomb<'a>(pub &'a AtomicUsize, pub usize);

impl Drop for Bomb<'_> {
    fn drop(&mut self) {
        self.0.fetch_add(self.1, Ordering::Relaxed);
    }
}

pub type Stored<'a> = Pin<Box<dyn Future<Output = usize> + 'a>>;

pub fn make(c: &AtomicUsize, w: usize) -> Stored<'_> {
    let b = Bomb(c, w);
    let fut = Box::pin(async move {
        let b = b;
        b.1 * 2
    });
    fut
}

pub async fn f(c: &AtomicUsize) -> usize {
    let kept: Option<Stored<'_>> = Some(make(c, 1));
    let other = make(c, 10);
    drop(other);
    match kept {
        Some(fut) => fut.await,
        None => 0,
    }
}
