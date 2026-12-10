// An async block that awaits HungOnce, joined with a ready async block by futures::future::join.
// The join is Pending while HungOnce is, and nothing wakes the task. The model sleeps at the
// Pending of the join's poll loop, so no total post holds (tests/lean/futures_pos_sleep_join.lean).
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

pub async fn f<F: Future<Output = u64> + Unpin>(inner: F) -> u64 {
    let hung = async move { HungOnce { polled: false, inner }.await };
    let (a, b) = futures::future::join(hung, async { 1u64 }).await;
    a + b
}
