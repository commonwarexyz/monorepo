// A generic function whose items are futures by their bounds joins its first two items, and a
// caller passes items that are a data type with a generated poll and a destructor. The first is
// pending, then the poll of the second panics. Rust's join drops its two futures in order as
// the polls left them (1, 2). The items would reach the callee as the computations that poll
// them (Std/TryJoinAll.lean Awaits), and such a computation drops its state inside its poll when
// the poll panics (2, then 1): refused where the items are passed.
use crate::common::Noisy;
use core::sync::atomic::AtomicUsize;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Polls inner, after a panic when boom is set.
pub struct Gate<'a, F> {
    inner: F,
    n: Noisy<'a>,
    boom: bool,
}

fn boom() {
    panic!("boom");
}

impl<F: Future<Output = u64> + Unpin> Future for Gate<'_, F> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        if self.boom {
            boom();
        }
        Pin::new(&mut self.inner).poll(cx)
    }
}

pub async fn pair<F: Future<Output = u64>>(futures: impl IntoIterator<Item = F>) -> u64 {
    let mut it = futures.into_iter();
    let (Some(a), Some(b)) = (it.next(), it.next()) else { return 0 };
    let (x, y) = futures::future::join(a, b).await;
    x + y
}

pub async fn f<F: Future<Output = u64> + Unpin>(log: &AtomicUsize, a: F, b: F) -> u64 {
    pair([Gate { inner: a, n: Noisy { log, id: 1 }, boom: false }, Gate { inner: b, n: Noisy { log, id: 2 }, boom: true }]).await
}
