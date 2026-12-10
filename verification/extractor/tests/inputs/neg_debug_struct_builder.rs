//! A Debug written with the builder chain of a Formatter: the DebugStruct that the chain holds
//! keeps a mutable borrow of the Formatter, and no hand model says what it leaves there.
use std::fmt;

pub struct S {
    pub len: usize,
}

pub fn f(s: &S, out: &mut fmt::Formatter<'_>) -> fmt::Result {
    out.debug_struct("S").field("len", &s.len).finish()
}
