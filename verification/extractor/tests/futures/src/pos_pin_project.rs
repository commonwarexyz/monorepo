// The projection that #[pin_project] writes: each field of the projection is a borrow of that
// field of the pinned value. The inner future is a type parameter, polled as a computation.
use pin_project::pin_project;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

#[pin_project]
pub struct Indexed<F> {
    #[pin]
    future: F,
    index: usize,
}

impl<F: Future<Output = u64>> Future for Indexed<F> {
    type Output = (usize, u64);

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<(usize, u64)> {
        let this = self.project();
        this.future.poll(cx).map(|v| (*this.index, v))
    }
}

async fn seven() -> u64 {
    7
}

pub async fn f() -> (usize, u64) {
    Indexed { future: seven(), index: 3 }.await
}
