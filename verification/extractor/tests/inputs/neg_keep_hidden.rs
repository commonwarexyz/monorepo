// A provided method of a trait that is not extracted whose result is an impl Trait. A call of the
// method takes no Cell instance, so its body, whose hidden type the translation refuses, is not
// read. The use of the hidden value in f is what is refused: its drop needs an instance at the
// hidden type, which the bounds of the trait do not give.
pub mod ext {
    use std::cell::Cell;

    pub struct Counter {
        pub left: Cell<u32>,
    }

    impl Iterator for Counter {
        type Item = u32;

        fn next(&mut self) -> Option<u32> {
            let n = self.left.get();
            if n == 0 {
                return None;
            }
            self.left.set(n - 1);
            Some(n)
        }
    }

    pub trait Supply {
        fn get(&self) -> u32;

        fn many(&self) -> impl Iterator<Item = u32> {
            Counter { left: Cell::new(self.get()) }
        }
    }
}

pub fn f<S: ext::Supply>(s: &S) -> u32 {
    let _ = s.many();
    s.get()
}
