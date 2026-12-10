// A future with a hand-written poll that polls a future it holds by value. self.index reads
// through Pin's Deref, &mut self.inner borrows through its DerefMut, and the inner poll is the
// poll of Now.
use crate::common::Now;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Tag {
    inner: Now,
    index: usize,
}

impl Future for Tag {
    type Output = (usize, u64);

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<(usize, u64)> {
        let index = self.index;
        Pin::new(&mut self.inner).poll(cx).map(|v| (index, v))
    }
}

pub async fn f() -> (usize, u64) {
    Tag { inner: Now(7), index: 3 }.await
}
