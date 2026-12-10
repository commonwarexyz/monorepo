// Arc<[T]>::from(&mut [T]) clones each element as the conversion of a shared slice does, and has
// no hand model: refused.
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
pub fn f(s: &mut [Bomb]) -> Arc<[Bomb]> {
    Arc::from(s)
}
