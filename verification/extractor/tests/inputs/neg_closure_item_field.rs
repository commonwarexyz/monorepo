// The function item of a model in a field of a generic struct, called by a generic helper.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
pub struct Holder<G> {
    pub g: G,
}
pub fn run_holder<G: FnOnce(Option<u32>, F) -> bool, F>(h: Holder<G>, o: Option<u32>, f: F) -> bool {
    (h.g)(o, f)
}
pub fn outer<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
    run_holder(Holder { g: Option::is_some_and }, o, f)
}
pub fn f() -> bool {
    let b = Bomb(1);
    outer(None, move |_| {
        let _x = b;
        true
    })
}
