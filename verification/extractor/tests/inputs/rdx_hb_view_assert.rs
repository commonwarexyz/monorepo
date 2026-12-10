// A generated poll that adds to a counter through a view of a slot of its state
// (IndexMut::index_mut): the overflow check panics while the view waits for its write-back.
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

pub struct Counter {
    pub n: u8,
    pub d: D,
}

pub struct Counters {
    pub v: Vec<Counter>,
    pub e: D,
}

impl Future for Counters {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let r = &mut self.v[0];
        r.n += 1;
        r.n += 1;
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let mut v = Vec::new();
    v.push(Counter { n: 254, d: D { log, id: 6 } });
    Counters { v, e: D { log, id: 7 } }.await;
}
