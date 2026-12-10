// A method of a trait impl sizes a vector by a parameter of the impl. Its binders would be
// those of the instance, which no call binds, so the size is refused.
pub struct Pair<T> {
    pub a: T,
    pub b: T,
}

pub trait Make {
    fn make(n: usize) -> usize;
}

pub struct W<T>(pub T);

impl<T> Make for W<T> {
    fn make(n: usize) -> usize {
        Vec::<Pair<T>>::with_capacity(n).len()
    }
}

pub fn f(n: usize) -> usize {
    <W<u64> as Make>::make(n)
}
