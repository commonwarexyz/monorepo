// The function of a model as a function pointer in an associated const of a generic impl: the
// item reaches the type parameter in the const's body, not in the body that calls it.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
pub struct Holder<F>(core::marker::PhantomData<F>);
impl<F: FnOnce(u32) -> bool> Holder<F> {
    pub const G: fn(Option<u32>, F) -> bool = Option::is_some_and;
}
pub fn outer<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
    (Holder::<F>::G)(o, f)
}
pub fn f() -> bool {
    let b = Bomb(2);
    outer(None, move |_| {
        let _x = b;
        true
    })
}
