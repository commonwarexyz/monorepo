// A method of a trait impl takes no Cell instance of a type parameter as a binder: the instance
// of its impl would take it, and a use of the trait method gives none.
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
}

pub struct Window<T> {
    pub start: u64,
    pub items: Vec<T>,
}

pub struct Keep<T: 'static> {
    pub m: &'static ext::Mutex<Window<T>>,
}

impl<T: 'static> Clone for Keep<T> {
    fn clone(&self) -> Self {
        let _ = self.m.replace(Window { start: 0, items: Vec::new() });
        Keep { m: self.m }
    }
}

pub fn f(k: &Keep<u8>) -> Keep<u8> {
    k.clone()
}
