// The callee moves the closure into another value instead of calling it. The state it would
// leave there does not come back.
struct Holder<G> {
    g: G,
}

fn keep(g: impl FnMut(u64)) -> usize {
    let h = Holder { g };
    std::mem::size_of_val(&h)
}

pub fn f() -> u64 {
    let mut total = 0u64;
    keep(|v| total += v);
    total
}
