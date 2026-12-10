// A crate whose generic function takes the size of Pair<T> as a binder, and writes it in
// reqs.txt for the crates that call it (xsize_b_pos, xsize_b_neg).
pub struct Pair<T> {
    pub a: T,
    pub b: T,
}

pub fn alloc<T>(n: usize) -> Vec<Pair<T>> {
    Vec::with_capacity(n)
}
