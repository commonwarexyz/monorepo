// A helper that owns its vector reads its capacity once and drops the vector. Each call
// reads another vector, so each call may draw its own answer, however often it runs.
#[inline(never)]
fn cap(v: Vec<u64>) -> usize {
    v.capacity()
}

pub fn f(a: Vec<u64>, b: Vec<u64>) -> usize {
    cap(a).wrapping_add(cap(b))
}
