// A stored future that the caller passes in: the crate's table holds only the async blocks the
// crate makes, so a code it does not hold runs Commonware.DynFut.foreign, the body of a future
// the model does not know, never a panic in place of the caller's future.
use core::future::Future;
use core::pin::Pin;

pub async fn f(fut: Pin<Box<dyn Future<Output = u64>>>) -> u64 {
    let own: Pin<Box<dyn Future<Output = u64>>> = Box::pin(async { 1 });
    own.await + fut.await
}
