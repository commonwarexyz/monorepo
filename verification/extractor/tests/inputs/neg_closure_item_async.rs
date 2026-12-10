// The function item of a model given as an argument inside an async block of a generic
// function, and awaited by the caller.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
pub fn apply<G: FnOnce(Option<u32>, F) -> bool, F>(g: G, o: Option<u32>, f: F) -> bool {
    g(o, f)
}
pub async fn outer<F: FnOnce(u32) -> bool>(o: Option<u32>, f: F) -> bool {
    apply(Option::is_some_and, o, f)
}
pub async fn f() -> bool {
    let b = Bomb(5);
    outer(None, move |_| {
        let _x = b;
        true
    })
    .await
}
