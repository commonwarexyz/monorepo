// select! attacked from the sides its tuple can be dropped from. The select owns its tuple of
// branch futures and drops it once, as the polls left it, one entry per branch: a handler runs
// after the tuple dropped (f), a branch whose drop panics lets the later branches drop before
// the panic goes on (g), each turn of a loop drops its own tuple (h), a select inside a branch
// drops its tuple inside the entry of that branch (k), and a branch drop that panics while a
// branch's panic unwinds lets the later branches drop, then aborts (m). The logs of Rust (lib.rs)
// and of the model (tests/lean/select_pos_select_attack.lean) are equal, but for n.
use crate::common::{hold, Loud};
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::AtomicUsize;
use core::task::{Context, Poll};

fn boom() {
    panic!("boom");
}

/// Moves its field a out, then panics.
pub struct Take<'a> {
    pub a: Option<Loud<'a>>,
    pub b: Loud<'a>,
}

impl Future for Take<'_> {
    type Output = usize;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<usize> {
        let _t = self.a.take();
        boom();
        Poll::Ready(0)
    }
}

/// The first branch wins and its handler panics: the tuple dropped after the await (3), then
/// the frame drops its local (9): P 39.
pub async fn f<B: Future<Output = ()>>(log: &AtomicUsize, b: B) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    commonware_macros::select! {
        y = async { 5usize } => {
            boom();
            y
        },
        x = hold(Loud { log, id: 3, boom: false }, b) => x,
    }
}

/// The first branch wins. The drop of the second branch logs and panics (3), the third branch
/// still drops (4), and the frame drops its local while the panic unwinds (9): P 349.
pub async fn g<B: Future<Output = ()>, C: Future<Output = ()>>(log: &AtomicUsize, b: B, c: C) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    commonware_macros::select! {
        y = async { 5usize } => y,
        x = hold(Loud { log, id: 3, boom: true }, b) => x,
        z = hold(Loud { log, id: 4, boom: false }, c) => z,
    }
}

/// A select in a loop: each turn the first branch wins and the tuple of that turn drops the
/// unpolled second branch (5, then 6). Then the frame panics and drops its local (9): P 569.
pub async fn h(log: &AtomicUsize) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    let mut n = 0usize;
    while n < 2 {
        commonware_macros::select! {
            y = async { 1usize } => {
                n += y;
            },
            x = hold(Loud { log, id: 5 + n, boom: false }, async {}) => {
                n += x;
            },
        }
    }
    boom();
    n
}

/// A select inside the first branch, both of its branches pending. The second branch wins: the
/// outer tuple drops the first branch, whose inner tuple drops inside that one entry: its first
/// branch logs and panics (5), its second still drops (6). The frame drops its local while the
/// panic unwinds (9): P 569.
pub async fn k<B: Future<Output = ()>, C: Future<Output = ()>>(log: &AtomicUsize, b: B, c: C) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    commonware_macros::select! {
        y = async {
            commonware_macros::select! {
                p = hold(Loud { log, id: 5, boom: true }, b) => p,
                q = hold(Loud { log, id: 6, boom: false }, c) => q,
            }
        } => y,
        x = async { 7usize } => x,
    }
}

/// The first branch is pending, the generated poll of the second moves a field out and panics:
/// its poll drops what it moved (1), then the tuple drops as one value while that panic unwinds:
/// the drop of the first branch logs and panics (3), the later branch still drops (2), and the
/// process aborts: 132.
pub async fn m<B: Future<Output = ()>>(log: &AtomicUsize, b: B) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    commonware_macros::select! {
        y = hold(Loud { log, id: 3, boom: true }, b) => y,
        x = Take { a: Some(Loud { log, id: 1, boom: false }), b: Loud { log, id: 2, boom: false } } => x,
    }
}

/// Two values, dropped a first.
pub struct Pair<'a> {
    pub a: Loud<'a>,
    pub b: Loud<'a>,
}

/// A branch future that owns a pair and waits for wait.
pub async fn hold_pair<F: Future<Output = ()>>(p: Pair<'_>, wait: F) -> usize {
    wait.await;
    p.a.id + p.b.id
}

/// The first branch is pending, the generated poll of the second panics after it moved a field
/// out (1). While that panic unwinds the tuple drops: the pair of the first branch drops its a,
/// which logs and panics (3), then its own later part b, which logs and panics too (4), and the
/// process aborts: 134. The model's drop glue of Pair stops at a, so it drops the tuple's later
/// branch instead (2) and aborts at 132 (tests/lean/select_pos_select_attack.lean).
pub async fn n<B: Future<Output = ()>>(log: &AtomicUsize, b: B) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    let p = Pair { a: Loud { log, id: 3, boom: true }, b: Loud { log, id: 4, boom: true } };
    commonware_macros::select! {
        y = hold_pair(p, b) => y,
        x = Take { a: Some(Loud { log, id: 1, boom: false }), b: Loud { log, id: 2, boom: false } } => x,
    }
}

/// The first branch is a computation that panics in its poll: its own unwind drops its local
/// inside that poll (5) and leaves it spent. Then the tuple drops as the first entry of the
/// frame's unwind, the spent branch with nothing and the second branch (3), then the frame's
/// local (9): P 539.
pub async fn p<B: Future<Output = ()>>(log: &AtomicUsize, b: B) -> usize {
    let _x = Loud { log, id: 9, boom: false };
    commonware_macros::select! {
        y = async {
            let _l = Loud { log, id: 5, boom: false };
            boom();
            1usize
        } => y,
        x = hold(Loud { log, id: 3, boom: false }, b) => x,
    }
}

/// Both branches wait on futures that never wake the task: the select is Pending at its first
/// poll and nothing polls it again.
pub async fn q<B: Future<Output = ()>, C: Future<Output = ()>>(log: &AtomicUsize, b: B, c: C) -> usize {
    commonware_macros::select! {
        y = hold(Loud { log, id: 3, boom: false }, b) => y,
        x = hold(Loud { log, id: 4, boom: false }, c) => x,
    }
}
