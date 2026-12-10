// Rc<[T]>::from(&[T]) clones each element as Arc<[T]>::from does, and has no hand model: refused.
use std::rc::Rc;
pub struct Bomb(pub u32);
impl Clone for Bomb {
    fn clone(&self) -> Self {
        panic!()
    }
}
impl Drop for Bomb {
    fn drop(&mut self) {}
}
pub fn f(s: &[Bomb]) -> Rc<[Bomb]> {
    Rc::from(s)
}
