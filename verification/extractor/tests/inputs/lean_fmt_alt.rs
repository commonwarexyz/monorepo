// A fmt called on a formatter with #, as {:#?} calls it. write! hands its argument a new
// formatter of default options, so Inner writes COMPACT, and the formatter of Outer keeps its #.
// Debug of an integer on a formatter with # is its Display, which writes the empty prefix first
// (pad_integral).
use std::fmt;

pub struct Inner;

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if f.alternate() { "ALT" } else { "COMPACT" })
    }
}

pub struct Outer {
    pub inner: Inner,
}

impl fmt::Debug for Outer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.inner)
    }
}

pub struct Num(pub u32);

impl fmt::Debug for Num {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

pub fn outer(o: &Outer, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(o, f)
}

pub fn num(n: &Num, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(n, f)
}

pub fn f() {}
