// h changes its argument before it returns a future that keeps the borrow. Dropping that
// future without an await would lose the change, because the new value only comes back
// through the await.
fn h<'a>(x: &'a mut u64) -> impl core::future::Future<Output = ()> + 'a {
    *x += 1;
    async move {
        *x += 1;
    }
}

pub async fn f(x: &mut u64) {
    let _fut = h(x);
}
