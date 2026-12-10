// An adapter over a RangeInclusive borrowed mutably.
pub fn f(a: u64, b: u64) -> bool {
    let mut r = a..=b;
    let x = (&mut r).map(|v| v + 1).any(|v| v == 3);
    x && r.is_empty()
}
