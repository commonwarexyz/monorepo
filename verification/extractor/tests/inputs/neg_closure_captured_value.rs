// The closure given to Option::map captures a value of a type parameter that is no callable.
// Its drop can run code, and the value is not a need of the function: refused.
pub struct Slots(pub Option<u64>);
impl Slots {
    fn keep<T>(self, held: T) -> Option<u64> {
        self.0.map(move |x| {
            let _kept = &held;
            x
        })
    }
}
pub fn f(s: Slots) -> Option<u64> {
    s.keep(String::new())
}
