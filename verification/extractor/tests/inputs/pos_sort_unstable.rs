// Integers: equal elements are identical, so the stable model is exact.
pub fn f(v: &mut Vec<(u64, u32)>) -> usize {
    v.sort_unstable();
    v.len()
}
