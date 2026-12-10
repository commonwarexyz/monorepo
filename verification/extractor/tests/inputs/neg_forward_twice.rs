// A shared borrow of the mutable reference that is read twice is not a receiver of one call.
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
        let r = &self;
        let p = r.peek() + r.peek();
        self.n = p;
    }
}

pub fn f(c: &mut Counter) {
    ext::Source::bump(c);
}
