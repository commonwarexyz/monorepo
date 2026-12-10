// An async block that changes an atomic before it reads a ticket. Each copy of the ticket
// made from it would run the change again, where Rust runs it once.
pub mod ext {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    pub struct Ticket {
        pub reply: Option<u64>,
    }

    impl Ticket {
        pub fn from_future<F: Future<Output = u64>>(_fut: F) -> Ticket {
            Ticket { reply: None }
        }
    }

    impl Future for Ticket {
        type Output = u64;
        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u64> {
            Poll::Ready(self.reply.unwrap_or(0))
        }
    }
}

use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &'static AtomicU64, t: ext::Ticket) -> ext::Ticket {
    ext::Ticket::from_future(async move {
        a.fetch_add(1, Ordering::Relaxed);
        t.await
    })
}
