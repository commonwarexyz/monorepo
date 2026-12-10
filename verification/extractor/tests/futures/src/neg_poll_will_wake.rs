// A poll that compares a stored waker with the waker of its context. The model has no wakers:
// refused.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

pub struct Parked {
    polls: u32,
    waker: Option<Waker>,
}

impl Future for Parked {
    type Output = u32;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u32> {
        self.polls += 1;
        let same = self.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker()));
        if same {
            return Poll::Ready(self.polls);
        }
        Poll::Ready(0)
    }
}

pub async fn f() -> u32 {
    Parked { polls: 0, waker: None }.await
}
