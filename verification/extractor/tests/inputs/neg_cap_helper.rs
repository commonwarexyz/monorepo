// A helper that reads the capacity, called twice. Each call would draw its own answer, where
// Rust's answers agree for an unchanged vector.
#[inline(never)]
fn cap(v: &Vec<u64>) -> usize {
    v.capacity()
}

pub fn f(v: &Vec<u64>) -> bool {
    cap(v) == cap(v)
}
