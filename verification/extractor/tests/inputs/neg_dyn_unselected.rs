// An unsizing to dyn Future in a function that dyn_futures does not select is refused.
use core::future::Future;
use core::pin::Pin;

pub fn other() -> Pin<Box<dyn Future<Output = u64>>> {
    Box::pin(async { 1 })
}

pub fn f() -> Pin<Box<dyn Future<Output = u64>>> {
    other()
}
