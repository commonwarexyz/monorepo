// A generated poll whose impl takes a future type parameter, written as the computation Future T,
// given a future that is a data type (HungOnce, whose poll is generated): refused at the await.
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

pub struct Race<A> {
    a: A,
    b: A,
}

impl<A: Future<Output = u64> + Unpin> Future for Race<A> {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        if let Poll::Ready(v) = Pin::new(&mut self.a).poll(cx) {
            return Poll::Ready(v);
        }
        Pin::new(&mut self.b).poll(cx)
    }
}

pub async fn f<F: Future<Output = u64> + Unpin>(first: F, second: F) -> u64 {
    let a = HungOnce { polled: false, inner: first };
    let b = HungOnce { polled: false, inner: second };
    Race { a, b }.await
}
