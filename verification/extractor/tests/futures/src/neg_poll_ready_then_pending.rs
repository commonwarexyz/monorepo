// A poll that hands its context to an inner poll, which is ready, and then returns Pending: no
// waker is registered on that path. Refused by the Pending rule.
use crate::common::Now;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Late {
    inner: Now,
    seen: bool,
}

impl Future for Late {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        let v = match Pin::new(&mut self.inner).poll(cx) {
            Poll::Ready(v) => v,
            Poll::Pending => return Poll::Pending,
        };
        if !self.seen {
            self.seen = true;
            return Poll::Pending;
        }
        Poll::Ready(v)
    }
}

pub async fn f() -> u64 {
    Late { inner: Now(7), seen: false }.await
}
