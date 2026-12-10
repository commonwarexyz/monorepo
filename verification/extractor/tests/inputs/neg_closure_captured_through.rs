// The callable parameter reaches the closure through a generic helper, as Cache::insert hands
// its own to Cache::insert_as. The caller of the outer function gives a closure that owns a Bomb.
pub struct Bomb(pub u64);
impl Drop for Bomb {
    fn drop(&mut self) {
        panic!("bomb dropped");
    }
}
pub struct Slots(pub Option<u64>);
impl Slots {
    fn inner<E: FnOnce(u64) -> u64>(self, key: u64, evicted: E) -> Option<u64> {
        self.0.map(|_| evicted(key))
    }
    fn outer<E: FnOnce(u64) -> u64>(self, key: u64, evicted: E) -> Option<u64> {
        self.inner(key, evicted)
    }
}
pub fn f(s: Slots, n: u64) -> Option<u64> {
    let b = Bomb(n);
    s.outer(n, move |k| {
        let held = &b;
        k + held.0
    })
}
