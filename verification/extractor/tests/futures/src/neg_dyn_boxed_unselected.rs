// FutureExt::boxed in a function that dyn_futures does not select is refused.
use futures::future::{BoxFuture, FutureExt as _};

pub fn g(x: u64) -> u64 {
    x + 1
}

pub fn f(x: u64) -> BoxFuture<'static, u64> {
    let y = g(x);
    async move { y }.boxed()
}
