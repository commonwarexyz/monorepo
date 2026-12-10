// A generated poll that passes a view of a slot of its state (IndexMut::index_mut) to a function
// that empties it and then panics. The view waits for its write-back across that call, so the
// state the poll would hand back is not the one Rust's owner drops.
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

fn empty(x: &mut Option<D>) {
    *x = None;
    boom();
}

impl Future for Slots {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let r = &mut self.v[0];
        empty(r);
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let mut v = Vec::new();
    v.push(Some(D { log, id: 6 }));
    Slots { v, n: D { log, id: 7 } }.await;
}
