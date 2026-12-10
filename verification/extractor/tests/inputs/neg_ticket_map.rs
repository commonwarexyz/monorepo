// A ticket made by Option::map from a future that changes an atomic, with the constructor of
// the ticket passed as a function.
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

pub fn f(a: &'static AtomicU64) -> Option<ext::Ticket> {
    let fut = async move { a.fetch_add(1, Ordering::Relaxed) };
    Some(fut).map(ext::Ticket::from_future)
}
