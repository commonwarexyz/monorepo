// The closure given to Option::map captures another closure, which owns the callable parameter.
// Only a captured parameter itself moves to the callers: refused.
pub struct Slots(pub Option<u64>);
impl Slots {
    fn take_map<E: FnOnce(u64) -> u64>(self, key: u64, evicted: E) -> Option<u64> {
        let call = move |k: u64| evicted(k);
        self.0.map(move |_| call(key))
    }
}
pub fn f(s: Slots, n: u64) -> Option<u64> {
    s.take_map(n, |k| k + 1)
}
