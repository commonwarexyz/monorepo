// An Arc over a value whose drop runs no code stays its content.
use std::sync::Arc;
pub fn f(a: Arc<u64>) -> u64 {
    let b = a.clone();
    *b
}
