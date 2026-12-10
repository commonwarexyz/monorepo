// A poll that returns Pending without handing its context to any poll, so no waker is
// registered: Rust never polls it again. The model would poll again and
// finish. Refused by the Pending rule.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct LostWake(pub bool);

impl Future for LostWake {
    type Output = u32;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u32> {
        if !self.0 {
            self.0 = true;
            Poll::Pending
        } else {
            Poll::Ready(42)
        }
    }
}

pub async fn f() -> u32 {
    LostWake(false).await
}
