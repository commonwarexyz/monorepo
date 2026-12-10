// A generic function that takes a vector of futures, called with a vector of a future that is a
// data type: refused, the items of a Vec are not embedded.
use crate::common::Now;
use std::future::Future;

pub async fn sum<F: Future<Output = u64>>(futures: Vec<F>) -> u64 {
    let mut total = 0;
    for fut in futures {
        total += fut.await;
    }
    total
}

pub async fn f() -> u64 {
    let mut v = Vec::new();
    v.push(Now(3));
    v.push(Now(4));
    sum(v).await
}
