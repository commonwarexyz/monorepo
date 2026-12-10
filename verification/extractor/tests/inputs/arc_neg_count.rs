// The strong count of a counted Arc has no row.
use std::sync::Arc;
pub struct Guard(pub u64);
impl Drop for Guard {
    fn drop(&mut self) {}
}
pub fn f(a: Arc<Guard>) -> usize {
    Arc::strong_count(&a)
}
