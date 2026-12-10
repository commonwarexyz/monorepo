// An impl Future that hides a data type with a destructor, pushed into a vector, which holds it
// until the vector drops. Refused at the push (poll.rs hidden_uses).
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

pub async fn f(log: &AtomicUsize) -> u64 {
    let mut v = Vec::new();
    v.push(held(log));
    let n = v.len() as u64;
    drop(v);
    n
}
