// A data type with a generated poll holds, in a field, an impl Future that hides a data type with a
// destructor. Its poll would poll the field as the computation that awaits it, which drops it
// inside its poll when the poll panics, where Rust drops it with the struct, in field order.
// Refused where the struct is built (poll.rs hidden_uses).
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

pub struct Wrap<F> {
    inner: F,
}

impl<F: Future<Output = u64> + Unpin> Future for Wrap<F> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

pub async fn f(log: &AtomicUsize) -> u64 {
    Wrap { inner: held(log) }.await
}
