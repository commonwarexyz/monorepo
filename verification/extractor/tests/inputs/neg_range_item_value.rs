// Iterator::any taken as a function item: its calls through the value walk the range with
// RangeInclusive::try_fold.
use core::ops::RangeInclusive;
fn apply<P: FnMut(u64) -> bool, G: FnOnce(&mut RangeInclusive<u64>, P) -> bool>(g: G, r: &mut RangeInclusive<u64>, p: P) -> bool {
    g(r, p)
}
pub fn f(a: u64, b: u64) -> (bool, u64) {
    let mut r = a..=b;
    let x = apply(Iterator::any, &mut r, |v: u64| v == 3);
    (x, *r.start())
}
