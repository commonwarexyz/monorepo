// A select! branch that is an impl Future whose hidden type is a future with a generated poll and
// a destructor. The translation writes the branch as the computation that awaits that future,
// which drops it inside its poll when the poll panics, where Rust drops it with the tuple of
// branches, after the branches in front of it. Refused where the branch future goes into the
// tuple (poll.rs hidden_uses).
use crate::common::{hold, Loud};
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::AtomicUsize;
use core::task::{Context, Poll};

pub struct Held<'a> {
    pub n: Loud<'a>,
}

impl Future for Held<'_> {
    type Output = usize;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<usize> {
        Poll::Ready(self.n.id)
    }
}

fn held(log: &AtomicUsize) -> impl Future<Output = usize> + '_ {
    Held { n: Loud { log, id: 1, boom: false } }
}

pub async fn f<B: Future<Output = ()>>(log: &AtomicUsize, b: B) -> usize {
    commonware_macros::select! {
        y = hold(Loud { log, id: 3, boom: false }, b) => y,
        x = held(log) => x,
    }
}
