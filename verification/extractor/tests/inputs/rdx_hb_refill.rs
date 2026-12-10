// Generated polls with a drop and replace whose old value panics in its drop. rustc's cleanup
// moves the new value in before the unwind goes on, so the owner drops the new value. The model
// hands back the state after that refill.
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

/// Two values of a nested part.
pub struct Pair {
    pub a: B,
    pub b: D,
}

/// Replaces a field of a nested part.
pub struct Nested {
    pub s: Pair,
    pub c: D,
}

impl Future for Nested {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let log = self.c.log;
        self.s.a = B { log, id: 3, boom: false };
        Poll::Ready(())
    }
}

/// Replaces an Option field that holds a value which panics in its drop.
pub struct Opt {
    pub a: Option<B>,
    pub b: D,
}

impl Future for Opt {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let log = self.b.log;
        self.a = Some(B { log, id: 3, boom: false });
        Poll::Ready(())
    }
}

/// Two replacements: the first old value drops quietly, the second panics.
pub struct Two {
    pub a: B,
    pub b: D,
    pub c: B,
}

impl Future for Two {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let log = self.b.log;
        self.a = B { log, id: 3, boom: false };
        self.c = B { log, id: 4, boom: false };
        Poll::Ready(())
    }
}

/// Replaces a field whose old value panics in its drop.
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

/// Polls a Refill: the refilled inner state comes back into the outer one.
pub struct Outer {
    pub inner: Refill,
    pub c: D,
}

impl Future for Outer {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

/// Moves a field into a local, then replaces a field whose old value panics: the cleanup moves
/// the new value in, then the poll's unwind drops the local.
pub struct WithLocal {
    pub a: B,
    pub b: D,
    pub d: Option<D>,
}

impl Future for WithLocal {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let _t = self.d.take();
        let log = self.b.log;
        self.a = B { log, id: 3, boom: false };
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let s = Pair { a: B { log, id: 1, boom: true }, b: D { log, id: 2 } };
    Nested { s, c: D { log, id: 5 } }.await;
}

pub async fn g(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Opt { a: Some(B { log, id: 1, boom: true }), b: D { log, id: 2 } }.await;
}

pub async fn h(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Two { a: B { log, id: 1, boom: false }, b: D { log, id: 2 }, c: B { log, id: 5, boom: true } }.await;
}

pub async fn k(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let inner = Refill { a: B { log, id: 1, boom: true }, b: D { log, id: 2 } };
    Outer { inner, c: D { log, id: 5 } }.await;
}

pub async fn m(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    WithLocal { a: B { log, id: 1, boom: true }, b: D { log, id: 2 }, d: Some(D { log, id: 6 }) }.await;
}
