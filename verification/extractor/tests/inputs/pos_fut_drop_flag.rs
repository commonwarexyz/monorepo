// A future parameter that is dropped on one path only is owed at the await under its flag.
pub async fn f<F: core::future::Future<Output = ()>>(cond: bool, a: F, b: F) {
    if cond {
        drop(a);
    }
    b.await;
}
