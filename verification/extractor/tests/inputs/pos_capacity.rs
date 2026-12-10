// The element sizes of u64 and of a plain struct are part of their Lean types.
pub struct Pair {
    pub a: u64,
    pub b: u32,
}

pub fn f(n: usize) -> usize {
    let v: Vec<u64> = Vec::with_capacity(n);
    let w: Vec<Pair> = Vec::with_capacity(n);
    v.len() + w.len()
}
