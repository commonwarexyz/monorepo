// A method of a type that is not extracted, whose body keeps a value of a type parameter in a
// cell, is declared without a body and takes no Cell instance. Its body stays out of the
// generated files: no definition is made from it.
pub mod ext {
    pub struct Mutex<T> {
        value: Option<T>,
    }

    impl<T> Mutex<T> {
        pub fn replace(&self, value: T) -> T {
            let _ = &self.value;
            value
        }
    }

    pub struct Stash<T: 'static> {
        pub m: &'static Mutex<Option<T>>,
    }

    impl<T: 'static> Stash<T> {
        pub fn keep(&self, v: T) {
            let _ = self.m.replace(Some(v));
        }
    }
}

pub fn f(s: &ext::Stash<u32>, v: u32) {
    s.keep(v)
}
