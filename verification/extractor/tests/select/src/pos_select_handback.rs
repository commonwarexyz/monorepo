// select! over branches that drop values, one of them a future with a generated poll. The
// select owns its tuple of branch futures and drops it once, as the polls left it: after its
// await, at a panic of a branch's poll as the first entry of the unwind, or when the frame is
// dropped while the select waits, before the frame's own values. The logs of Rust (lib.rs) and
// of the model (tests/lean/select_pos_select_handback.lean) are equal for f, g, h, k and m.
use crate::common::{hold, Loud};
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::AtomicUsize;
use core::task::{Context, Poll};

/// Moves its field a out, then panics.
pub struct Take<'a> {
    pub a: Option<Loud<'a>>,
    pub b: Loud<'a>,
}

fn boom() {
    panic!("boom");
}

impl Future for Take<'_> {
    type Output = usize;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<usize> {
        let _t = self.a.take();
        boom();
        Poll::Ready(0)
    }
}

pub async fn f<B: Future<Output = ()>>(log: &AtomicUsize, b: B) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    commonware_macros::select! {
        y = hold(Loud { log, id: 3, boom: false }, b) => y,
        x = Take { a: Some(Loud { log, id: 1, boom: false }), b: Loud { log, id: 2, boom: false } } => x,
    }
}

/// Pending at every poll, with a field that logs when it drops.
pub struct Wait<'a, F> {
    pub inner: F,
    pub n: Loud<'a>,
}

impl<F: Future<Output = ()> + Unpin> Future for Wait<'_, F> {
    type Output = usize;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<usize> {
        match Pin::new(&mut self.inner).poll(cx) {
            Poll::Ready(()) => Poll::Ready(1),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// The first branch wins at once: the select drops the tuple after its await (3), the handler
/// runs, and the frame drops its local at its end (9).
pub async fn g<B: Future<Output = ()>>(log: &AtomicUsize, b: B) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    commonware_macros::select! {
        y = async { 5usize } => y,
        x = hold(Loud { log, id: 3, boom: false }, b) => x,
    }
}

/// Both branches wait. Dropped while it waits in the select, the frame drops the tuple as the
/// polls left it (3, then 4), then its local (9).
pub async fn h<B: Future<Output = ()>, W: Future<Output = ()> + Unpin>(log: &AtomicUsize, b: B, w: W) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    commonware_macros::select! {
        y = hold(Loud { log, id: 3, boom: false }, b) => y,
        x = Wait { inner: w, n: Loud { log, id: 4, boom: false } } => x,
    }
}

/// Three branches, the middle one panics: the poll drops what it moved (1), then the tuple drops
/// as left (3, 2, 5), then the local (9): 13259.
pub async fn k<B: Future<Output = ()>, C: Future<Output = ()>>(log: &AtomicUsize, b: B, c: C) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    commonware_macros::select! {
        y = hold(Loud { log, id: 3, boom: false }, b) => y,
        x = Take { a: Some(Loud { log, id: 1, boom: false }), b: Loud { log, id: 2, boom: false } } => x,
        z = hold(Loud { log, id: 5, boom: false }, c) => z,
    }
}

/// Ready at its first poll, after it moved a field out, which drops when the poll returns.
pub struct Give<'a> {
    pub a: Option<Loud<'a>>,
    pub b: Loud<'a>,
}

impl Future for Give<'_> {
    type Output = usize;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<usize> {
        let t = self.a.take();
        Poll::Ready(t.map_or(0, |l| l.id))
    }
}

/// The generated branch wins: its poll drops what it moved (1). The select drops the tuple after
/// its await, the pending branch (3) and the winner as its poll left it (2), the handler returns
/// 1, and the frame drops its local at its end (9): 1329.
pub async fn m<B: Future<Output = ()>>(log: &AtomicUsize, b: B) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    commonware_macros::select! {
        y = hold(Loud { log, id: 3, boom: false }, b) => y,
        x = Give { a: Some(Loud { log, id: 1, boom: false }), b: Loud { log, id: 2, boom: false } } => x,
    }
}
