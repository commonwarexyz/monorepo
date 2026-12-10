// A closure that owns a Bomb reaches the model of Option::is_some_and through a function item
// passed as an argument of a generic helper: outer hands its F to the model by that value, so F
// is a need of outer, and the caller's closure is refused.
pub struct Bomb(pub u32);

impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}

pub fn apply<G: FnOnce(Option<u32>, F) -> bool, F>(g: G, o: Option<u32>, f: F) -> bool {
    g(o, f)
}

pub fn outer<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
    apply(Option::is_some_and, o, f)
}

pub fn f() -> bool {
    let b = Bomb(1);
    outer(None, move |_| {
        let _x = b;
        true
    })
}
