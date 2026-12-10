// A RangeInclusive walked by next only: a for loop, and next on a range that is read after.
pub fn f(a: u64, b: u64) -> u64 {
    let mut s: u64 = 0;
    for v in a..=b {
        s = s.wrapping_add(v);
    }
    let mut r = a..=b;
    let x = r.next().unwrap_or(0);
    s.wrapping_add(x).wrapping_add(*r.start())
}
