// Inside an impl of a trait, a &self method called on &mut self goes through the impl of the
// trait for &mut T. The trait is listed under forwards, so the call is the call on T.
pub mod ext {
    pub trait Source {
        fn peek(&self) -> u64;
        fn bump(&mut self);
    }

    impl<T: Source + ?Sized> Source for &mut T {
        fn peek(&self) -> u64 {
            (**self).peek()
        }

        fn bump(&mut self) {
            (**self).bump()
        }
    }
}

pub struct Counter {
    n: u64,
}

impl ext::Source for Counter {
    fn peek(&self) -> u64 {
        self.n
    }

    fn bump(&mut self) {
        let p = self.peek();
        self.n = p + 1;
    }
}

pub fn f(c: &mut Counter) {
    ext::Source::bump(c);
}
