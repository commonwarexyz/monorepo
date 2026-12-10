// A helper reads the capacity of the vector it owns, then hands the vector back. Called
// twice on one vector, it would draw two answers where Rust's agree.
fn cap(v: Vec<u64>) -> (Vec<u64>, usize) {
    let c = v.capacity();
    (v, c)
}

pub fn f(v: Vec<u64>) -> bool {
    let (v, a) = cap(v);
    let (_, b) = cap(v);
    a == b
}
