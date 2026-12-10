// A poll that hands on the Pending of its inner poll with ready!: the poll of a set of futures,
// which can be pending (the model of FuturesUnordered is pending after an oracle answer of 0).
use crate::common::Now;
use futures::stream::{FuturesUnordered, StreamExt as _};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct First {
    futures: FuturesUnordered<Now>,
}

impl Future for First {
    type Output = u64;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        let v = std::task::ready!(self.futures.poll_next_unpin(cx));
        Poll::Ready(v.unwrap_or(0) + 1)
    }
}

pub async fn f(xs: Vec<u64>) -> u64 {
    let futures = xs.into_iter().map(Now).collect();
    First { futures }.await
}
