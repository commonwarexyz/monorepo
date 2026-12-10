// futures::future::join of a coroutine and an impl Future whose hidden type is a future with a
// generated poll and a destructor. The join model polls its futures as computations, and the
// computation of the hidden future would drop it inside its poll when the poll panics, where
// Rust drops it later with the join, after the future in front of it. Refused where it is given
// to join, in every body (poll.rs hidden_uses).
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

fn held(log: &AtomicUsize) -> impl Future<Output = u64> + '_ {
    Held { n: Noisy { log, id: 1 } }
}

pub async fn f(log: &AtomicUsize) -> u64 {
    let (a, b) = futures::future::join(async { 2u64 }, held(log)).await;
    a + b
}
