// A generic wrapper hands its callable parameter to Option::is_some_and, whose model drops it
// unrun at None. The wrapper is accepted, and each call of it is checked: this caller gives it a
// closure that owns a Bomb.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
fn wrap<F: FnOnce(u32) -> bool>(o: Option<u32>, g: F) -> bool {
    o.is_some_and(g)
}
pub fn f(o: Option<u32>) -> bool {
    let b = Bomb(1);
    wrap(o, move |x| {
        let k = &b;
        x == k.0
    })
}
