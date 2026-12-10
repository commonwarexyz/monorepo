// A Pin over another pointer inside a value, never polled: its Lean type would be the pointer,
// and the Deref of the Pin would skip the pointer's own deref. Refused at the type.
use std::ops::Deref;
use std::pin::Pin;

pub struct Counter(pub u32);
impl Deref for Counter {
    type Target = u32;
    fn deref(&self) -> &u32 { &self.0 }
}
pub struct Holder { pub p: Pin<Counter> }

pub fn f(h: Holder) -> u32 {
    *h.p
}
