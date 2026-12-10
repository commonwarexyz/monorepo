// A dyn future that another crate makes is a program of its model, not the data of a stored
// future, so a function that dyn_futures selects refuses it.
pub mod ext {
    use core::future::Future;
    use core::pin::Pin;

    pub fn make() -> Pin<Box<dyn Future<Output = u64>>> {
        Box::pin(async { 1 })
    }
}

pub async fn f() -> u64 {
    let fut = ext::make();
    fut.await
}
