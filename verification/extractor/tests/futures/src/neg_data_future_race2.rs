// The same with two type parameters: the data type fills the first one.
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

pub struct Race<A, B> {
    a: A,
    b: B,
}

impl<A: Future<Output = u64> + Unpin, B: Future<Output = u64> + Unpin> Future for Race<A, B> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        if let Poll::Ready(v) = Pin::new(&mut self.a).poll(cx) {
            return Poll::Ready(v);
        }
        Pin::new(&mut self.b).poll(cx)
    }
}

pub async fn f<F, G>(inner: F, other: G) -> u64
where
    F: Future<Output = u64> + Unpin,
    G: Future<Output = u64> + Unpin,
{
    Race { a: HungOnce { polled: false, inner }, b: other }.await
}
