// The await of a data-type future drops its state when the await ends: the Noisy inside the
// awaited future drops before the local dropped after the await.
use crate::common::Noisy;
use core::sync::atomic::AtomicUsize;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Held<'a> {
    value: u32,
    held: Noisy<'a>,
}

impl Future for Held<'_> {
    type Output = u32;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u32> {
        Poll::Ready(self.value)
    }
}

pub async fn f(log: &AtomicUsize) -> u32 {
    let first = Noisy { log, id: 1 };
    let v = Held { value: 5, held: Noisy { log, id: 2 } }.await;
    drop(first);
    v
}
