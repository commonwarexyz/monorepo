// The same conversion where Arc is its content: Lean would answer it with From<T> for T.
use std::sync::Arc;
#[derive(Debug)]
pub struct Bomb(pub u32);
impl Clone for Bomb {
    fn clone(&self) -> Self {
        panic!()
    }
}
pub fn f(s: &[Bomb]) -> usize {
    let a: Arc<[Bomb]> = Arc::from(s);
    a.len()
}
