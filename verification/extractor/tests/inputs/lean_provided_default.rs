// A trait whose provided methods B replaces and A leaves to their default bodies. twice and
// room are replaced by B, so each is a field of the class that A's instance sets from the
// generated default body. plus is replaced by no impl: a function over any instance.
pub trait Count: Sized {
    fn base(&self) -> u64;

    fn twice(&self) -> u64 {
        self.base() * 2
    }

    fn room(&self, n: usize) -> usize {
        let v: Vec<Self> = Vec::with_capacity(n);
        v.len() + n
    }

    fn plus(&self, n: u64) -> u64 {
        self.twice() + n
    }
}

pub struct A(pub u64);

pub struct B(pub u64);

impl Count for A {
    fn base(&self) -> u64 {
        self.0
    }
}

impl Count for B {
    fn base(&self) -> u64 {
        self.0 + 1
    }

    fn twice(&self) -> u64 {
        self.0 * 10
    }

    fn room(&self, n: usize) -> usize {
        n * 2
    }
}

fn total<T: Count>(t: &T, n: u64, k: usize) -> (u64, usize) {
    (t.plus(n), t.room(k))
}

pub fn f(a: u64, b: u64) -> ((u64, usize), (u64, usize)) {
    (total(&A(a), 1, 4), total(&B(b), 1, 4))
}
