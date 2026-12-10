// A future parameter held across the await of another one is owed there.
pub async fn f<F: core::future::Future<Output = ()>, G: core::future::Future<Output = ()>>(a: F, b: G) {
    b.await;
    a.await;
}
