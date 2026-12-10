// A ticket made from an Option that holds a future which changes an atomic.
pub mod ext {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    pub struct Ticket {
        pub reply: Option<u64>,
    }

    impl Ticket {
        pub fn from_opt<F: Future<Output = u64>>(_fut: Option<F>) -> Ticket {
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

pub fn f(a: &'static AtomicU64) -> ext::Ticket {
    let fut = async move { a.fetch_add(1, Ordering::Relaxed) };
    ext::Ticket::from_opt(Some(fut))
}
