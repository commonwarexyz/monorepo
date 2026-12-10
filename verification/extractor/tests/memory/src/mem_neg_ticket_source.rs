//! A Shared made from a future that issues work of its own is not a ticket.
use futures_util::future::{BoxFuture, FutureExt as _, Shared};

async fn work(x: u64) -> u64 {
    x + 1
}

pub fn f(x: u64) -> Shared<BoxFuture<'static, u64>> {
    async move { work(x).await }.boxed().shared()
}
