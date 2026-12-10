// A payload that is not an Error but converts into a boxed one goes into an io::Error. Its drop
// changes an atomic, and the model of an io::Error drops nothing.
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Bomb(pub &'static AtomicUsize);

impl Drop for Bomb {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

pub mod ext {
    pub struct Payload(pub super::Bomb);

    impl From<Payload> for Box<dyn std::error::Error + Send + Sync> {
        fn from(_: Payload) -> Self {
            unreachable!()
        }
    }
}

pub fn f(a: &'static AtomicUsize) {
    let _e = std::io::Error::other(ext::Payload(Bomb(a)));
}
