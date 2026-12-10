// Arc<[T]>::from(&[T]) clones each element: at a counted Arc the call takes the hand instance
// that clones them (the row of NAMED), where a counted Arc.new of the slice would skip them.
use std::sync::Arc;
pub struct Bomb(pub u32);
impl Clone for Bomb {
    fn clone(&self) -> Self {
        panic!()
    }
}
impl Drop for Bomb {
    fn drop(&mut self) {}
}
pub fn f(s: &[Bomb]) -> Arc<[Bomb]> {
    Arc::from(s)
}
