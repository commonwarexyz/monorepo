// A poll that stores the waker of its context, for another thread to wake later. The model has
// no wakers: refused.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

pub struct Parked {
    done: bool,
    waker: Option<Waker>,
}

impl Future for Parked {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.done {
            return Poll::Ready(());
        }
        self.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

pub async fn f() {
    Parked { done: false, waker: None }.await
}
