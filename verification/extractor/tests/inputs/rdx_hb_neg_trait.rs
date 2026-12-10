// A generated poll that calls a trait method at a type parameter on a field of its state. The
// impl the caller chooses empties the field and then panics, and Rust's owner drops the state as
// the method left it. The poll would hand back the state from before the call.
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

pub trait Clean {
    fn clean(&mut self);
}

pub struct Slot {
    pub a: Option<D>,
}

impl Clean for Slot {
    fn clean(&mut self) {
        self.a = None;
        boom();
    }
}

pub struct Gen<S> {
    pub s: S,
    pub b: D,
}

impl<S: Clean + Unpin> Future for Gen<S> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        self.s.clean();
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Gen { s: Slot { a: Some(D { log, id: 1 }) }, b: D { log, id: 2 } }.await;
}
