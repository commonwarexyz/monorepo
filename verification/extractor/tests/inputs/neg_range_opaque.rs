// An impl Iterator result that hides a RangeInclusive, walked by any and read after.
fn mk() -> impl Iterator<Item = u64> {
    1..=3u64
}
pub fn f() -> Option<u64> {
    let mut it = mk();
    let _ = it.any(|x| x == 9);
    it.next()
}
