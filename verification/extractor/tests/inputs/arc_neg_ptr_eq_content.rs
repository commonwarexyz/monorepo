// ptr_eq of an Arc that is its content: the content model cannot answer it.
use std::sync::Arc;
pub fn f(a: Arc<u64>, b: Arc<u64>) -> bool {
    Arc::ptr_eq(&a, &b)
}
