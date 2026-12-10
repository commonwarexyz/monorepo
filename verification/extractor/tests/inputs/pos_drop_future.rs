// A future that is dropped without an await still owns its captures. Their destructors
// run, so the drop must stay in the output as an uninterpreted effect.
async fn hold<T>(x: T) -> T {
    x
}

pub async fn f<T>(c: bool, x: T) -> Option<T> {
    let fut = hold(x);
    if c {
        return None;
    }
    Some(fut.await)
}
