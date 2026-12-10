// A vector taken out through a mutable borrow after its capacity read lives on, and its
// next owner could read it again.
pub fn f(mut v: Vec<u64>) -> (Vec<u64>, usize) {
    let c = v.capacity();
    let w = std::mem::take(&mut v);
    (w, c)
}
