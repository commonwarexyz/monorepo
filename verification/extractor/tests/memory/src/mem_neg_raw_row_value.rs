//! BytesMut::capacity passed as a function item.
use bytes::BytesMut;
fn apply<A, R, G: FnOnce(A) -> R>(g: G, a: A) -> R {
    g(a)
}
pub fn f(b: BytesMut) -> usize {
    apply(BytesMut::capacity, &b)
}
