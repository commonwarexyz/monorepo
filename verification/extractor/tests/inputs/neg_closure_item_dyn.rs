// The function of a model behind a trait object that a generic helper calls: the item names the
// type parameter where it is made, before the coercion hides it.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
pub fn outer<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
    let g: &dyn Fn(Option<u32>, F) -> bool = &Option::is_some_and;
    g(o, f)
}
pub fn f() -> bool {
    let b = Bomb(2);
    outer(None, move |_| {
        let _x = b;
        true
    })
}
