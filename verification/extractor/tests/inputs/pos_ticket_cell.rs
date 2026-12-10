// A value that holds a ticket is made by a model from a value whose future lives under a lock, as
// journal Blobs::get makes an Option<Blob> from a sealed blob whose page cache is under a lock. The
// Lean value of the lock is the index of its cell, so every copy reaches the one future there
// (peephole.rs non_ticket_future, cells.rs).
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
    pub inflight: ext::Mutex<Option<Pin<Box<dyn Future<Output = u64> + Send>>>>,
}

pub enum Blob<'a> {
    Tail(&'a ext::Ticket),
    Sealed(Sealed),
}

pub fn f(s: Option<Sealed>) -> Option<Blob<'static>> {
    s.map(Blob::Sealed)
}
