// A call of a trait method names a field of the class, which takes no Cell instance: the call
// runs the method of the impl it resolves to. The provided body of a trait that is not
// extracted, which holds a type the translation refuses, is not read for the values it keeps.
pub mod ext {
    use std::cell::Cell;

    pub struct Shared {
        pub count: Cell<u32>,
    }

    pub trait Supply {
        fn get(&self) -> u32;

        fn many(&self) -> u32 {
            let s = Shared { count: Cell::new(1) };
            s.count.get() + self.get()
        }
    }
}

pub fn f<S: ext::Supply>(s: &S) -> u32 {
    s.many()
}
