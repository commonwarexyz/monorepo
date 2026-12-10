// A content listed under counted_arcs counts although its drop runs no code.
use std::sync::Arc;
pub struct Plain(pub u64);
pub fn f(a: Arc<Plain>, b: Arc<Plain>) -> bool {
    Arc::ptr_eq(&a, &b)
}
