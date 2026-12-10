//! A generic caller that uses the hidden result type of a trait method through the bound its
//! trait declares: the binder its caller would bind at the revealed type is refused.

pub trait Src {
    fn items(&self, n: u64) -> impl Iterator<Item = u64>;
}

pub struct Base(pub u64);

pub struct Wrap<S>(pub S);

impl Src for Base {
    fn items(&self, n: u64) -> impl Iterator<Item = u64> {
        0..n
    }
}

impl<S: Src> Src for Wrap<S> {
    fn items(&self, n: u64) -> impl Iterator<Item = u64> {
        self.0.items(n + 1)
    }
}

pub fn sum_all<S: Src>(s: &S, n: u64) -> u64 {
    let mut t = 0;
    for x in s.items(n) {
        t += x;
    }
    t
}

pub fn f() -> u64 {
    sum_all(&Wrap(Base(1)), 3) * 10 + sum_all(&Base(2), 4)
}
