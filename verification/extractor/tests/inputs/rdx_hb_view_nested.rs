// A generated poll that holds a view of a slot of a vector of vectors of its state (two
// IndexMut::index_mut views) across a call that panics.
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

pub struct Grid {
    pub v: Vec<Vec<Option<D>>>,
    pub n: D,
}

impl Future for Grid {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let r = &mut self.v[0][0];
        let _t = r.take();
        boom();
        *r = None;
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let mut row = Vec::new();
    row.push(Some(D { log, id: 6 }));
    let mut v = Vec::new();
    v.push(row);
    Grid { v, n: D { log, id: 7 } }.await;
}
