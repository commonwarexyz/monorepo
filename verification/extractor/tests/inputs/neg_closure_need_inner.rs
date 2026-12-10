// A closure in the body of a generic function hands the function's callable parameter to
// Option::is_some_and. The caller gives a closure that owns a Bomb.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
fn wrap<F: FnOnce(u32) -> bool>(o: Option<u32>, g: F) -> bool {
    let run = move || o.is_some_and(g);
    run()
}
pub fn f(o: Option<u32>) -> bool {
    let b = Bomb(1);
    wrap(o, move |x| {
        let k = &b;
        x == k.0
    })
}
