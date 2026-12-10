// The capacity helper with the meaning of raw memory on.
#[inline(never)]
fn cap(v: &Vec<u64>) -> usize {
    v.capacity()
}

pub fn f(v: &Vec<u64>) -> bool {
    cap(v) == cap(v)
}
