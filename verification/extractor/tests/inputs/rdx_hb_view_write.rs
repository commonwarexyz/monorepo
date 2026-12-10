// A generated poll that writes a slot of its state through a view (IndexMut::index_mut), then
// panics, then uses the view again. Rust drops the old value at the write and its owner drops
// the new one. The model writes the view back right after each write through it, so at the
// panic no write-back waits and the state it hands back has the new value.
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
        let log = self.n.log;
        let r = &mut self.v[0];
        *r = Some(D { log, id: 4 });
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
