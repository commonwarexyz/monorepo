// The need of a callable parameter goes through a generic function that forwards it: outer
// gives its parameter to inner, which hands it to Option::is_some_and. The caller of outer gives
// a closure that owns a Bomb.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
fn inner<G: FnOnce(u32) -> bool>(o: Option<u32>, g: G) -> bool {
    o.is_some_and(g)
}
fn outer<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
    inner(o, f)
}
pub fn f(o: Option<u32>) -> bool {
    let b = Bomb(1);
    outer(o, move |x| {
        let k = &b;
        x == k.0
    })
}
