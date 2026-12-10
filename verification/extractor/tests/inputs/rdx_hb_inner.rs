// Generated polls that poll an inner future whose generated poll panics after it wrote its
// state. Each poll gets its future by Pin<&mut Self>, the inner one inside the outer state: at
// the panic the inner poll's locals drop, then the outer poll's, and the owner drops the outer
// future as both polls left it. The model hands the inner state back into the outer one, and
// the outer state back to the awaiting frame.
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll};

/// A value whose drop appends its number to the log, one decimal digit per drop: the log v
/// becomes 10 v + id.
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

/// Polls a Take.
pub struct Mid {
    pub inner: Take,
    pub c: D,
}

impl Future for Mid {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

/// Polls a Mid, which polls a Take: two levels hand the state back.
pub struct Top {
    pub mid: Mid,
    pub e: D,
}

impl Future for Top {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.mid).poll(cx)
    }
}

/// Replaces a field of its own, then polls a Take: the old value drops at the write, the new
/// one with the owner.
pub struct WriteFirst {
    pub inner: Take,
    pub c: D,
}

impl Future for WriteFirst {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let log = self.c.log;
        self.c = D { log, id: 7 };
        Pin::new(&mut self.inner).poll(cx)
    }
}

/// Moves its field out and is ready: the moved value drops as its poll returns.
pub struct Give {
    pub a: Option<D>,
}

impl Future for Give {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let _t = self.a.take();
        Poll::Ready(())
    }
}

/// Polls a Give, which is ready, then a Take, which panics: the state of both comes back.
pub struct Seq {
    pub first: Give,
    pub second: Take,
    pub c: D,
}

impl Future for Seq {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let _ = Pin::new(&mut self.first).poll(cx);
        Pin::new(&mut self.second).poll(cx)
    }
}

/// Polls a Take that it holds in a Box.
pub struct BoxInner {
    pub inner: Box<Take>,
    pub c: D,
}

impl Future for BoxInner {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut *self.inner).poll(cx)
    }
}

/// Replaces b at its first poll and waits on y. At the poll after y is ready it moves b out and
/// panics: the state written at the first poll is the one the second poll starts from.
pub struct Later<F> {
    pub y: F,
    pub n: u8,
    pub log: &'static AtomicUsize,
    pub a: Option<D>,
    pub b: Option<D>,
}

impl<F: Future<Output = ()> + Unpin> Future for Later<F> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.n == 0 {
            self.n = 1;
            let log = self.log;
            self.b = Some(D { log, id: 7 });
        }
        match Pin::new(&mut self.y).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => {
                let _t = self.b.take();
                boom();
                Poll::Ready(())
            }
        }
    }
}

/// Polls a Later.
pub struct Wrap<F> {
    pub inner: Later<F>,
    pub c: D,
}

impl<F: Future<Output = ()> + Unpin> Future for Wrap<F> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let mid = Mid { inner: Take { a: Some(D { log, id: 1 }), b: D { log, id: 2 } }, c: D { log, id: 5 } };
    Top { mid, e: D { log, id: 6 } }.await;
}

pub async fn g(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    WriteFirst { inner: Take { a: Some(D { log, id: 1 }), b: D { log, id: 2 } }, c: D { log, id: 5 } }.await;
}

pub async fn h(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let first = Give { a: Some(D { log, id: 3 }) };
    Seq { first, second: Take { a: Some(D { log, id: 1 }), b: D { log, id: 2 } }, c: D { log, id: 5 } }.await;
}

pub async fn k(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    BoxInner { inner: Box::new(Take { a: Some(D { log, id: 1 }), b: D { log, id: 2 } }), c: D { log, id: 5 } }.await;
}

pub async fn m<F: Future<Output = ()> + Unpin>(log: &'static AtomicUsize, y: F) {
    let _x = D { log, id: 9 };
    let inner = Later { y, n: 0, log, a: Some(D { log, id: 1 }), b: Some(D { log, id: 2 }) };
    Wrap { inner, c: D { log, id: 5 } }.await;
}
