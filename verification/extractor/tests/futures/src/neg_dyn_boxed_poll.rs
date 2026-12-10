// FutureExt::boxed of a future that is not an async block (a data type with a poll of its own)
// is refused: only an async block made in the same body is a stored future.
use crate::common::Now;
use futures::future::{BoxFuture, FutureExt as _};

pub fn f() -> BoxFuture<'static, u64> {
    Now(5).boxed()
}
