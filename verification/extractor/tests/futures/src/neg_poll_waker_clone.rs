// A poll that wakes its own task through a clone of the waker of its context. The model has no
// wakers: refused.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Spin(u32);

impl Future for Spin {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 == 0 {
            return Poll::Ready(());
        }
        self.0 -= 1;
        cx.waker().clone().wake();
        Poll::Pending
    }
}

pub async fn f() {
    Spin(2).await
}
