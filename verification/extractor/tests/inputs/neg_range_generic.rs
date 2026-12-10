// A generic walk given a RangeInclusive borrowed mutably.
fn walk<I: Iterator<Item = u64>>(mut i: I) -> bool {
    i.any(|v| v == 3)
}

pub fn f(a: u64, b: u64) -> bool {
    let mut r = a..=b;
    walk(&mut r)
}
