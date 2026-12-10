// A Copy type with a Clone impl of its own is not TrivialClone: std clones each element of the
// slice, where a copy of the bytes would skip the clones. Its drop runs no code, so the Arc is
// its content in Lean: refused.
use std::sync::Arc;
#[derive(Copy)]
pub struct Loud(pub u32);
impl Clone for Loud {
    fn clone(&self) -> Self {
        panic!()
    }
}
pub fn f(s: &[Loud]) -> Arc<[Loud]> {
    Arc::from(s)
}
