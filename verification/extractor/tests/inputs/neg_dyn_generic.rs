// A stored future that captures a value of a type parameter: rustc keeps a vtable per
// instantiation, and one table per output type is generated, so it is refused.
use core::future::Future;
use core::pin::Pin;

pub fn f<T: Send + 'static>(x: T) -> Pin<Box<dyn Future<Output = u64>>> {
    Box::pin(async move {
        drop(x);
        1
    })
}
