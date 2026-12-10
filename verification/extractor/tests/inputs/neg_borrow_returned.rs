// A callee returns a mutable reference that borrows none of its arguments. There is no
// place to write back to, so no write-back model can serve it.
pub fn f() -> u64 {
    let r: &'static mut u64 = Box::leak(Box::new(1));
    *r += 1;
    *r
}
