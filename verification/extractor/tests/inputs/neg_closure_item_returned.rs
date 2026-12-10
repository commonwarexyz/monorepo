// The function item of a model returned inside a struct by a generic function of its own.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
pub struct Holder<G> {
    pub g: G,
}
pub fn pick<F: FnOnce(u32) -> bool>() -> Holder<impl FnOnce(Option<u32>, F) -> bool> {
    Holder { g: Option::is_some_and }
}
pub fn outer<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
    let h = pick::<F>();
    (h.g)(o, f)
}
pub fn f() -> bool {
    let b = Bomb(3);
    outer(None, move |_| {
        let _x = b;
        true
    })
}
