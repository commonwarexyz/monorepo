// A generic function whose items are futures by their bounds, called with an array of a future
// that is a data type: the caller passes the items as the computations that poll them.
use crate::common::Now;
use std::future::Future;

pub async fn sum<F: Future<Output = u64>>(futures: impl IntoIterator<Item = F>) -> u64 {
    let mut total = 0;
    for fut in futures {
        total += fut.await;
    }
    total
}

pub async fn f() -> u64 {
    sum([Now(3), Now(4)]).await
}
