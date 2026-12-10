// A poll that hands its context to a helper that is not a poll, which wakes the task, and then
// returns the Pending of an inner poll. The model has no wakers: refused.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Nudged<F> {
    inner: F,
}

fn nudge(cx: &mut Context<'_>) {
    cx.waker().wake_by_ref();
}

impl<F: Future<Output = u64> + Unpin> Future for Nudged<F> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        nudge(cx);
        Pin::new(&mut self.inner).poll(cx)
    }
}

pub async fn f<F: Future<Output = u64> + Unpin>(inner: F) -> u64 {
    Nudged { inner }.await
}
