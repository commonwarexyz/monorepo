// A closure that captures the callable with state goes to Option::map, whose model takes a
// callable with state by value and drops it there.
pub fn f<F: FnMut(u64) -> u64>(o: Option<u64>, mut g: F) -> Option<u64> {
    o.map(|x| g(x))
}
