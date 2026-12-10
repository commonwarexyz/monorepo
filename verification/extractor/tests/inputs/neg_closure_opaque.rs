// The closure hidden behind an impl FnOnce return type (an opaque alias). It owns the Bomb.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
fn make(b: Bomb) -> impl FnOnce(u32) -> bool {
    move |x| {
        let k = &b;
        x == k.0
    }
}
pub fn f(o: Option<u32>) -> bool {
    o.is_some_and(make(Bomb(1)))
}
