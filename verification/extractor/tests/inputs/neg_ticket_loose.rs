// A value that holds a ticket is made by a model from a value that holds a future outside any
// cell: its copies would each run that future, so it stays refused.
pub mod ext {
    use std::cell::UnsafeCell;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    pub struct Ticket {
        pub reply: Option<u64>,
    }

    impl Future for Ticket {
        type Output = u64;
        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u64> {
            Poll::Ready(self.reply.unwrap_or(0))
        }
    }

    pub struct Mutex<T> {
        value: UnsafeCell<T>,
    }
}

use std::future::Future;
use std::pin::Pin;

pub struct Sealed {
    pub inflight: Option<Pin<Box<dyn Future<Output = u64> + Send>>>,
}

pub enum Blob<'a> {
    Tail(&'a ext::Ticket),
    Sealed(Sealed),
}

pub fn f(s: Option<Sealed>) -> Option<Blob<'static>> {
    s.map(Blob::Sealed)
}
