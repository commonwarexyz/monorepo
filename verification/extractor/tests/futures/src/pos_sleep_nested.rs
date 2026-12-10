// HungOnce behind two generated async fns. Over a future that never wakes the task the first
// poll is Pending and nothing polls the task again. The model sleeps at the Pending of the
// innermost poll loop, so no total post holds (tests/lean/futures_pos_sleep_nested.lean).
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct HungOnce<F> {
    polled: bool,
    inner: F,
}

impl<F: Future<Output = u64> + Unpin> Future for HungOnce<F> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        if self.polled {
            return Poll::Ready(42);
        }
        self.polled = true;
        Pin::new(&mut self.inner).poll(cx)
    }
}

async fn g<F: Future<Output = u64> + Unpin>(inner: F) -> u64 {
    HungOnce { polled: false, inner }.await
}

pub async fn f<F: Future<Output = u64> + Unpin>(inner: F) -> u64 {
    g(inner).await + 1
}
