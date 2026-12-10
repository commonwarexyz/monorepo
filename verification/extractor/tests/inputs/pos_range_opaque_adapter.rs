// An impl Iterator result that hides an adapter over a Range, walked by all: the rule decides at
// the hidden type, which is no RangeInclusive.
pub struct Bufs {
    pub v: Vec<u64>,
}
impl Bufs {
    fn iter(&self) -> impl Iterator<Item = &u64> + Clone {
        (0..self.v.len()).map(|i| &self.v[i])
    }
}
pub fn f(b: &Bufs) -> bool {
    b.iter().all(|x| *x % 2 == 0)
}
