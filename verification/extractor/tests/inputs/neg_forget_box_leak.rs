// A Drain moved into a Box that is leaked: Rust never runs the Drain's destructor, so the vector
// keeps only what precedes the drained range. The result of leak borrows through the handle.
pub fn f(v: &mut Vec<u32>) -> usize {
    let b = Box::new(v.drain(..1));
    let r = Box::leak(b);
    let _ = r.next();
    0
}
