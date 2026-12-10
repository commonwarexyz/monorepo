// A generic method hands its callable parameter to Option::unwrap_or_else, whose model drops it
// unrun at Some. Its caller gives it a closure that owns only a number: accepted.
pub struct Slots(pub Option<u64>);
impl Slots {
    fn take_or<F: FnOnce() -> u64>(self, make: F) -> u64 {
        self.0.unwrap_or_else(make)
    }
}
pub fn f(s: Slots, n: u64) -> u64 {
    s.take_or(move || n + 1)
}
