// A Pin over a pointer type parameter: a caller can give a pointer whose Deref runs code.
// Refused at the type.
use std::ops::Deref;
use std::pin::Pin;

pub fn f<P: Deref<Target = u32>>(p: Pin<P>) -> u32 {
    *p
}
