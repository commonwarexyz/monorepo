// An Arc over a value whose drop runs code: the model copies the content into each clone, so
// it would run the drop at every copy instead of once at the last.
use std::sync::Arc;
pub struct Guard(u64);
impl Drop for Guard {
    fn drop(&mut self) {}
}
pub fn f(g: Arc<Guard>) -> u64 {
    g.0
}
