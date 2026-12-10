// The same call through the impl for &mut T of a trait that forwards lists nowhere: the
// extractor does not know that the impl calls the method on T.
pub mod ext {
    pub trait Probe {
        fn peek(&self) -> u64;
        fn bump(&mut self);
    }

    impl<T: Probe + ?Sized> Probe for &mut T {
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

impl ext::Probe for Counter {
    fn peek(&self) -> u64 {
        self.n
    }

    fn bump(&mut self) {
        let p = self.peek();
        self.n = p + 1;
    }
}

pub fn f(c: &mut Counter) {
    ext::Probe::bump(c);
}
