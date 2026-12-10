// A generated poll that reaches its state through Pin::get_unchecked_mut, an unsafe function that
// unsafe_models does not list: refused, located. Rust: the moved field drops in the poll's unwind
// and the owner drops the rest.
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll};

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

fn boom() {
    panic!("boom");
}

pub struct Unchecked {
    pub a: Option<D>,
    pub b: D,
}

impl Future for Unchecked {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        // SAFETY: nothing is moved out of the pinned value itself.
        let this = unsafe { self.get_unchecked_mut() };
        let _t = this.a.take();
        boom();
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Unchecked { a: Some(D { log, id: 1 }), b: D { log, id: 2 } }.await;
}
