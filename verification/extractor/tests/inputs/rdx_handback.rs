// Futures whose generated poll panics after it wrote its state. Rust's poll gets the future by
// Pin<&mut Self>: at a panic the poll's own locals drop, the panic leaves the poll, and the
// owner drops the future as the poll left it: the awaiting frame first in its cleanup chain.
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

/// Moves a field out, then panics: the poll's unwind drops the moved value, the owner drops
/// the rest.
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

/// Replaces a field first: the old value drops at the write, the new one with the owner.
pub struct Replace {
    pub a: Option<D>,
    pub b: D,
}

impl Future for Replace {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let log = self.b.log;
        self.b = D { log, id: 3 };
        let _t = self.a.take();
        boom();
        Poll::Ready(())
    }
}

/// Polls an inner future whose poll panics after a write: the inner state comes back into the
/// outer one, which the owner drops.
pub struct Outer {
    pub inner: Take,
    pub c: D,
}

impl Future for Outer {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

/// Fills a slot of a vector, then panics: the slot holds the new value when the owner drops it.
pub struct Slots {
    pub v: Vec<Option<D>>,
    pub n: D,
}

impl Future for Slots {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let log = self.n.log;
        self.v[0] = Some(D { log, id: 4 });
        boom();
        Poll::Ready(())
    }
}

/// A value whose drop appends its number to the log, then panics when boom is set.
pub struct B {
    pub log: &'static AtomicUsize,
    pub id: usize,
    pub boom: bool,
}

impl Drop for B {
    fn drop(&mut self) {
        let v = self.log.load(Ordering::Relaxed);
        self.log.fetch_add(v * 9 + self.id, Ordering::Relaxed);
        if self.boom {
            boom();
        }
    }
}

/// Replaces a field whose old value panics in its drop: the cleanup moves the new value in
/// before the unwind goes on, so the owner drops the new one.
pub struct Refill {
    pub a: B,
    pub b: D,
}

impl Future for Refill {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let log = self.b.log;
        self.a = B { log, id: 3, boom: false };
        Poll::Ready(())
    }
}

/// Fills a slot whose old value panics in its drop: the slot holds the new value after it.
pub struct SlotRefill {
    pub v: Vec<Option<B>>,
    pub n: D,
}

impl Future for SlotRefill {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let log = self.n.log;
        self.v[0] = Some(B { log, id: 4, boom: false });
        Poll::Ready(())
    }
}

pub async fn m(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Refill { a: B { log, id: 1, boom: true }, b: D { log, id: 2 } }.await;
}

pub async fn n(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let mut v = Vec::new();
    v.push(Some(B { log, id: 6, boom: true }));
    SlotRefill { v, n: D { log, id: 7 } }.await;
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Take { a: Some(D { log, id: 1 }), b: D { log, id: 2 } }.await;
}

pub async fn g(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Replace { a: Some(D { log, id: 1 }), b: D { log, id: 2 } }.await;
}

pub async fn h(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Outer { inner: Take { a: Some(D { log, id: 1 }), b: D { log, id: 2 } }, c: D { log, id: 5 } }.await;
}

pub async fn k(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let mut v = Vec::new();
    v.push(Some(D { log, id: 6 }));
    Slots { v, n: D { log, id: 7 } }.await;
}
