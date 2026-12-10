// A generated poll that clears a vector of its state: Vec::clear sets the length to 0, then drops
// the elements, and the first drop panics. Rust's owner drops the empty vector. The poll would
// hand back the state from before the call, whose elements already dropped.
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

pub struct Clear {
    pub v: Vec<B>,
    pub n: D,
}

impl Future for Clear {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        self.v.clear();
        Poll::Ready(())
    }
}

pub async fn f(log: &'static AtomicUsize) {
    let _x = D { log, id: 9 };
    let mut v = Vec::new();
    v.push(B { log, id: 1, boom: true });
    v.push(B { log, id: 2, boom: false });
    Clear { v, n: D { log, id: 7 } }.await;
}
