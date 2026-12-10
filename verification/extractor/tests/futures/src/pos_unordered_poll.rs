// poll_next_unpin on a field of the pinned receiver, in a loop: the field is borrowed through
// Pin's DerefMut and written back. The set is collected from an iterator.
use crate::common::Now;
use futures::stream::{FuturesUnordered, StreamExt as _};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Sum {
    total: u64,
    futures: FuturesUnordered<Now>,
}

impl Future for Sum {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        loop {
            match self.futures.poll_next_unpin(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(v)) => self.total += v,
                Poll::Ready(None) => return Poll::Ready(self.total),
            }
        }
    }
}

pub async fn f(xs: Vec<u64>) -> u64 {
    let futures = xs.into_iter().map(Now).collect();
    Sum { total: 0, futures }.await
}
