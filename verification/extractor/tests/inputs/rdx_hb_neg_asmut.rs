// A generated poll that polls an inner future it holds in an Option, through Option::as_mut.
// Option::as_mut changes nothing and cannot panic, but it is a call that takes the state by &mut
// and is on no list of the extractor (UNWIND_UNCHANGED): refused, located. Rust: the inner poll's
// moved field drops in its unwind and the owner drops the rest.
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

/// Moves a field out, then panics.
pub struct Take {
    pub a: Option<D>,
    pub b: D,
}

impl Future for Take {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let _t = self.a.take();
        boom();
        Poll::Ready(())
    }
}

pub struct OptInner {
    pub inner: Option<Take>,
    pub c: D,
}

impl Future for OptInner {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        match self.inner.as_mut() {
            Some(t) => Pin::new(t).poll(cx),
            None => Poll::Ready(()),
        }
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    OptInner { inner: Some(Take { a: Some(D { log, id: 1 }), b: D { log, id: 2 } }), c: D { log, id: 5 } }.await;
}
