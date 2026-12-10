// A generic function takes the Cell instance of a type parameter whose value a cell stores as a
// binder, which its callers give.
pub mod ext {
    pub struct Mutex<T> {
        value: Option<T>,
    }

    impl<T> Mutex<T> {
        pub fn new(value: T) -> Self {
            Self { value: Some(value) }
        }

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

pub fn f<T>(m: &ext::Mutex<Window<T>>, w: Window<T>) -> Window<T> {
    m.replace(w)
}
