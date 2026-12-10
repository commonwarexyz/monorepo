// A trait method moves its callable parameter into a closure that it gives to Option::map. A
// trait method can be called through a bound that rustc does not resolve, so its parameter
// stays refused.
pub trait Take {
    fn take_map<E: FnOnce(u64) -> u64>(self, key: u64, evicted: E) -> Option<u64>;
}
pub struct Slots(pub Option<u64>);
impl Take for Slots {
    fn take_map<E: FnOnce(u64) -> u64>(self, key: u64, evicted: E) -> Option<u64> {
        self.0.map(|_| evicted(key))
    }
}
pub fn f(s: Slots, n: u64) -> Option<u64> {
    s.take_map(n, |k| k + 1)
}
