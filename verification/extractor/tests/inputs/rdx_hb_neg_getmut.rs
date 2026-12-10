// A generated poll that reaches its state through Pin::get_mut and then panics. Pin::get_mut
// changes nothing and cannot panic, but it is a call that takes the state by Pin<&mut Self> and
// is on no list of the extractor (UNWIND_UNCHANGED): refused, located. Rust: the moved field drops
// in the poll's unwind and the owner drops the rest.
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

pub struct GetMut {
    pub a: Option<D>,
    pub b: D,
    pub c: Option<u8>,
}

impl Future for GetMut {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let _t = this.a.take();
        let _v = this.c.unwrap();
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    GetMut { a: Some(D { log, id: 1 }), b: D { log, id: 2 }, c: None }.await;
}
