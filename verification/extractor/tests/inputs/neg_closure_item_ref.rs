// The function item of a model given by reference to a generic helper that calls it.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
pub fn apply_ref<G: Fn(Option<u32>, F) -> bool, F>(g: &G, o: Option<u32>, f: F) -> bool {
    g(o, f)
}
pub fn outer<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
    apply_ref(&Option::is_some_and, o, f)
}
pub fn f() -> bool {
    let b = Bomb(2);
    outer(None, move |_| {
        let _x = b;
        true
    })
}
