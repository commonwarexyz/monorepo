// A hand model (futures::future::join) awaits its futures through their Awaitable instances. A
// future that is a data type of this crate has none: refused at the call.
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
    let (a, b) = futures::future::join(HungOnce { polled: false, inner }, async { 1u64 }).await;
    a + b
}
