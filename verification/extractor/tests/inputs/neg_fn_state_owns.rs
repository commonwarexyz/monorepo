// A closure that keeps a mutable borrow and owns a vector. Dropping it frees the vector,
// which the state model of the closure does not run.
fn visit(mut g: impl FnMut(u64)) {
    g(1);
}

pub fn f() -> u64 {
    let mut total = 0u64;
    let t = &mut total;
    let v: Vec<u64> = Vec::new();
    visit(move |x| *t += x + v.len() as u64);
    total
}
