// Box<S> is S in Lean, so the instance of From<Box<S>> for S has the head of the hand model
// of From<T> for T, which rustc chose for S::from(s). Each call passes the instance of the impl
// rustc chose by name.
pub struct S(pub u32);

impl From<Box<S>> for S {
    fn from(b: Box<S>) -> Self {
        S(b.0 + 1)
    }
}

pub fn f(s: S) -> S {
    S::from(s)
}

pub fn g(b: Box<S>) -> S {
    S::from(b)
}
