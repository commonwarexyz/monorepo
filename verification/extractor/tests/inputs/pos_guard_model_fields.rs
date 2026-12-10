// The Rust fields of the guard hold a future behind a trait object, code that runs later. A type with a drop
// model stands for its hand model, so a std call whose result holds a guard keeps no hidden
// code: Option::expect hands the guard back, and its drop runs the drop model.
pub mod ext {
    use std::cell::Cell;
    use std::future::Future;
    use std::pin::Pin;

    pub struct Mutex {
        value: Cell<u64>,
    }

    pub struct Guard<'a> {
        lock: &'a Mutex,
        pending: Option<Pin<Box<dyn Future<Output = ()>>>>,
    }

    impl Mutex {
        pub fn lock(&self) -> Option<Guard<'_>> {
            Some(Guard { lock: self, pending: None })
        }
    }

    impl Guard<'_> {
        pub fn set(&mut self, value: u64) {
            self.lock.value.set(value);
        }
    }

    impl Drop for Guard<'_> {
        fn drop(&mut self) {
            self.pending = None;
        }
    }
}

pub fn f(m: &ext::Mutex) {
    let mut guard = m.lock().expect("locked");
    guard.set(1);
    drop(guard);
}
