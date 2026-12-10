// The drop of a type parameter runs code: an Arc over T that does not count is refused.
use std::sync::Arc;

pub fn f<T>(a: Arc<T>) -> Arc<T> {
    let b = a.clone();
    drop(b);
    a
}
