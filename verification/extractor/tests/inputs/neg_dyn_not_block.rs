// The future of an async fn call boxed and unsized to dyn Future: only an async block made in
// the same body is a stored future, so it is refused.
use core::future::Future;
use core::pin::Pin;

async fn g(x: u64) -> u64 {
    x + 1
}

pub fn f(x: u64) -> Pin<Box<dyn Future<Output = u64>>> {
    Box::pin(g(x))
}
