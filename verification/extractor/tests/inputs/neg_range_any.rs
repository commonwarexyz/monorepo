// any on a RangeInclusive that is read afterwards: core walks it with try_fold, which ends at
// start = end with exhausted set, where a walk with next ends at end + 1.
pub fn f(a: u64, b: u64) -> (bool, u64) {
    let mut r = a..=b;
    let x = r.any(|v| v == 3);
    (x, *r.start())
}
