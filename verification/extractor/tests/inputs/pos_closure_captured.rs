// A generic method moves its callable parameter into a closure that it gives to Option::map,
// whose model drops the closure unrun at None. The captured parameter is a need of the method,
// and its caller gives a closure that owns nothing: accepted.
pub struct Slots(pub Option<u64>);
impl Slots {
    fn take_map<E: FnOnce(u64) -> u64>(self, key: u64, evicted: E) -> Option<u64> {
        self.0.map(|_| evicted(key))
    }
}
pub fn f(s: Slots, n: u64) -> Option<u64> {
    s.take_map(n, |k| k + 1)
}
