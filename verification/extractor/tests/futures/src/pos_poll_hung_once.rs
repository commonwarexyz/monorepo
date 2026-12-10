// A poll that marks itself polled and hands on the Pending of its inner future, then is Ready
// on its next poll without polling the inner future again. Over a future that never wakes the
// task it hangs: nothing polls it a second time. The model sleeps after that Pending and may
// never be woken, so no total post holds (tests/lean/futures_pos_poll_hung_once.lean).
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
    HungOnce { polled: false, inner }.await
}
