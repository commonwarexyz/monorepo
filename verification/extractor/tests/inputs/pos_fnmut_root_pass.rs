// A root hands its callable with state to a helper that calls it twice. The helper is written as
// its variant 'lend, which threads the state and gives the callable back.
fn twice<F: FnMut(u64) -> u64>(mut g: F) -> u64 {
    let a = g(1);
    let b = g(2);
    a.wrapping_add(b)
}

pub fn f<F: FnMut(u64) -> u64>(g: F) -> u64 {
    twice(g)
}
