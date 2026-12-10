// A poll that polls a future of its own and hands on its Pending, but the future drops when the
// poll returns, and with it the registration of the waker: Rust never polls again. Refused by
// the Pending rule: a drop stands between the inner Pending and the return.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// A future with a destructor, ready at its first poll.
pub struct Leaf(pub u64);

impl Drop for Leaf {
    fn drop(&mut self) {}
}

impl Future for Leaf {
    type Output = u64;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u64> {
        Poll::Ready(self.0)
    }
}

pub struct Fresh;

impl Future for Fresh {
    type Output = u64;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        let mut leaf = Leaf(7);
        match Pin::new(&mut leaf).poll(cx) {
            Poll::Ready(v) => Poll::Ready(v),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub async fn f() -> u64 {
    Fresh.await
}
