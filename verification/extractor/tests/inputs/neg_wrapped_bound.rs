// A generic callee whose bound has a generated impl for the wrapper that swaps its references.
pub mod ext {
    pub struct Lim<T> {
        pub inner: T,
    }

    pub struct Ch<A, B> {
        pub a: A,
        pub b: B,
    }

    pub fn lim<T>(inner: T) -> Lim<T> {
        Lim { inner }
    }

    pub fn ch<A, B>(a: A, b: B) -> Ch<A, B> {
        Ch { a, b }
    }
}

pub trait Flip {
    fn flip(&mut self);
}

impl<'a> Flip for ext::Ch<&'a mut Vec<u64>, &'a mut Vec<u64>> {
    fn flip(&mut self) {
        std::mem::swap(&mut self.a, &mut self.b);
    }
}

pub fn g<B: Flip>(b: &mut B) {
    b.flip();
}

pub fn f(x: &mut Vec<u64>, y: &mut Vec<u64>) {
    let mut h = ext::ch(x, y);
    g(&mut h);
}
