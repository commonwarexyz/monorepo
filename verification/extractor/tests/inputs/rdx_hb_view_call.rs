// A generated poll that holds a view of a slot of its state (IndexMut::index_mut) across a call
// that panics, and writes through the view after it. Rust writes through the reference at once,
// and the model writes the view back when the borrow ends, after the panic site.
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

pub struct Slots {
    pub v: Vec<Option<D>>,
    pub n: D,
}

impl Future for Slots {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let r = &mut self.v[0];
        boom();
        let _t = r.take();
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let mut v = Vec::new();
    v.push(Some(D { log, id: 6 }));
    Slots { v, n: D { log, id: 7 } }.await;
}
