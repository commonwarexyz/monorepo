// Generated polls that write their state and then panic at sites of other kinds: the drop of a
// temporary, a function that reads the state by shared reference, an assert, an overflow check,
// and Option::unwrap.
// Rust's owner drops the state as the poll left it, and so does the model.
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
            panic!("boom");
        }
    }
}

/// Moves a field out, then drops a temporary whose drop panics.
pub struct Temp {
    pub a: Option<D>,
    pub b: D,
}

impl Future for Temp {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let _t = self.a.take();
        let log = self.b.log;
        drop(B { log, id: 5, boom: true });
        Poll::Ready(())
    }
}

/// Moves a field out, then calls a function that reads the state by shared reference and
/// panics.
pub struct Check {
    pub a: Option<D>,
    pub b: D,
    pub c: Option<u8>,
}

impl Check {
    fn check(&self) {
        if self.c.is_none() {
            panic!("no c");
        }
    }
}

impl Future for Check {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let _t = self.a.take();
        self.check();
        Poll::Ready(())
    }
}

/// Moves a field out, then fails an assert.
pub struct Assert {
    pub a: Option<D>,
    pub b: D,
    pub c: Option<u8>,
}

impl Future for Assert {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let _t = self.a.take();
        assert!(self.c.is_some(), "no c");
        Poll::Ready(())
    }
}

/// Moves a field out, then adds to a counter at its maximum.
pub struct Count {
    pub a: Option<D>,
    pub b: D,
    pub n: u8,
}

impl Future for Count {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let _t = self.a.take();
        self.n += 1;
        Poll::Ready(())
    }
}

/// Moves a field out, then unwraps a None of its state.
pub struct Unwrap {
    pub a: Option<D>,
    pub b: D,
    pub c: Option<u8>,
}

impl Future for Unwrap {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let _t = self.a.take();
        let _v = self.c.unwrap();
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Temp { a: Some(D { log, id: 1 }), b: D { log, id: 2 } }.await;
}

pub async fn g(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Check { a: Some(D { log, id: 1 }), b: D { log, id: 2 }, c: None }.await;
}

pub async fn h(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Assert { a: Some(D { log, id: 1 }), b: D { log, id: 2 }, c: None }.await;
}

pub async fn k(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Count { a: Some(D { log, id: 1 }), b: D { log, id: 2 }, n: 255 }.await;
}

pub async fn m(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    Unwrap { a: Some(D { log, id: 1 }), b: D { log, id: 2 }, c: None }.await;
}
