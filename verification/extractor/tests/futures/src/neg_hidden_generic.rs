// An impl Future that hides a data type with a destructor, passed to a generic async function. The
// callee takes it as a computation, whose drop at a panic of its poll comes inside the poll; the
// rule does not look into the callee, so the call is refused (poll.rs hidden_uses).
use crate::common::Noisy;
use core::sync::atomic::AtomicUsize;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Held<'a> {
    n: Noisy<'a>,
}

impl Future for Held<'_> {
    type Output = u64;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u64> {
        Poll::Ready(self.n.id as u64)
    }
}

fn held(log: &AtomicUsize) -> impl Future<Output = u64> + Unpin + '_ {
    Held { n: Noisy { log, id: 1 } }
}

async fn first<F: Future<Output = u64>>(f: F) -> u64 {
    f.await
}

pub async fn f(log: &AtomicUsize) -> u64 {
    first(held(log)).await
}
