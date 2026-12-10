// A boxed FnOnce that owns a Bomb, given to the model.
pub struct Bomb(pub u32);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
pub fn f(o: Option<u32>) -> bool {
    let b = Bomb(1);
    let g: Box<dyn FnOnce(u32) -> bool> = Box::new(move |x| { let k = &b; x == k.0 });
    o.is_some_and(g)
}
