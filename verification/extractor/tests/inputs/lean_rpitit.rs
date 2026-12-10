//! A trait method whose result is a hidden impl Iterator, called through the class of its
//! trait: the class has a field for the hidden type, a forwarding impl gives it the type of the
//! inner call, and a concrete caller iterates the revealed type. Rust: f() = 910_000.

pub trait Src {
    fn get(&self) -> u64;
    fn items(&self, n: u64) -> impl Iterator<Item = u64>;
}

pub struct Base(pub u64);

pub struct Wrap<S>(pub S);

impl Src for Base {
    fn get(&self) -> u64 {
        self.0
    }

    fn items(&self, n: u64) -> impl Iterator<Item = u64> {
        0..n
    }
}

impl<S: Src> Src for Wrap<S> {
    fn get(&self) -> u64 {
        self.0.get() + 1
    }

    fn items(&self, n: u64) -> impl Iterator<Item = u64> {
        self.0.items(n + 1)
    }
}

pub fn f() -> u64 {
    let w = Wrap(Wrap(Base(7)));
    let mut total = w.get() * 100_000;
    for x in w.items(3) {
        total += x * 1000;
    }
    total
}
