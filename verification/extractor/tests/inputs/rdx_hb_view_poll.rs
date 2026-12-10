// A generated poll that polls an element of a vector of its state through a view
// (IndexMut::index_mut). The inner poll moves a field out and panics: Rust's owner drops the
// element as the inner poll left it, and the model writes the view back after the poll.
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

pub struct Many {
    pub v: Vec<Take>,
    pub n: D,
}

impl Future for Many {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let t = &mut self.v[0];
        Pin::new(t).poll(cx)
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let mut v = Vec::new();
    v.push(Take { a: Some(D { log, id: 1 }), b: D { log, id: 2 } });
    Many { v, n: D { log, id: 7 } }.await;
}
