// A generic Arc counts, so its instance at a content that does not count joins two Lean types.
use std::sync::Arc;
fn g<T>(a: Arc<T>) -> Arc<T> {
    a
}
pub fn f(a: Arc<u64>) -> Arc<u64> {
    g(a)
}
