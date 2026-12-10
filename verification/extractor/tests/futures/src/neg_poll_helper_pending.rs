// A poll that returns the Poll of a helper that gets no context. Whether the helper arranged a
// wake is not known. Refused by the Pending rule.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Helped(pub u32);

impl Helped {
    fn step(&mut self) -> Poll<u32> {
        if self.0 == 0 {
            Poll::Ready(1)
        } else {
            self.0 -= 1;
            Poll::Pending
        }
    }
}

impl Future for Helped {
    type Output = u32;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u32> {
        self.step()
    }
}

pub async fn f() -> u32 {
    Helped(1).await
}
