// The function item of a model given as an argument in an inherent method of a generic
// struct: the callable is a parameter of the impl, not of the method.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
pub fn apply<G: FnOnce(Option<u32>, F) -> bool, F>(g: G, o: Option<u32>, f: F) -> bool {
    g(o, f)
}
pub struct Caller<F> {
    pub f: F,
}
impl<F: FnOnce(u32) -> bool> Caller<F> {
    pub fn run(self, o: Option<u32>) -> bool {
        apply(Option::is_some_and, o, self.f)
    }
}
pub fn f() -> bool {
    let b = Bomb(4);
    let c = Caller {
        f: move |_: u32| {
            let _x = b;
            true
        },
    };
    c.run(None)
}
