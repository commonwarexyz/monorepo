// A function that returns impl Future built from a data type. Its callers see a future of the
// output, here and in other crates, so the value is returned as the await of that type.
use crate::common::Now;
use std::future::Future;

pub fn f(x: u64) -> impl Future<Output = u64> + Unpin {
    Now(x)
}

pub async fn g() -> u64 {
    f(5).await
}
