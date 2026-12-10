// An Arc over a value whose drop runs code counts its references (Std/Arc.lean): a clone is
// Clone (Arc T), a deref reads the content, and each drop is the drop of the Arc.
use std::sync::Arc;
pub struct Guard(pub u64);
impl Drop for Guard {
    fn drop(&mut self) {}
}
pub fn f(g: Arc<Guard>) -> u64 {
    let h = g.clone();
    h.0
}
