// A stored future (dyn_futures) whose async block awaits a new one made by the same function:
// the function and its block reach each other, refused at the function.
use core::future::Future;
use core::pin::Pin;

pub fn depth(n: u64) -> Pin<Box<dyn Future<Output = u64> + Send>> {
    Box::pin(async move { if n == 0 { 0 } else { depth(n - 1).await + 1 } })
}

pub async fn f(n: u64) -> u64 {
    depth(n).await
}
