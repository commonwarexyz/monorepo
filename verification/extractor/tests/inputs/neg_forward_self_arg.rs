// A method that names Self in another parameter takes a second &mut T, which the rewrite of
// the receiver alone would not follow.
pub mod ext {
    pub trait Source {
        fn peek(&self) -> u64;
        fn bump(&mut self);
        fn merge(&self, other: Self) -> u64;
    }

    impl<T: Source + ?Sized> Source for &mut T {
        fn peek(&self) -> u64 {
            (**self).peek()
        }

        fn bump(&mut self) {
            (**self).bump()
        }

        fn merge(&self, other: Self) -> u64 {
            (**self).peek() + other.peek()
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
        let mut other = Counter { n: 1 };
        let p = self.merge(&mut other);
        self.n = p;
    }

    fn merge(&self, other: Self) -> u64 {
        self.n + other.n
    }
}

pub fn f(c: &mut Counter) {
    ext::Source::bump(c);
}
