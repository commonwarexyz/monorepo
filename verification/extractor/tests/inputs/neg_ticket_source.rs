// A ticket is copied freely because every copy reads the same stored reply. This one is made
// from a future that does work of its own, so each copy would do that work again.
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

async fn work(a: &AtomicU64) -> u64 {
    a.fetch_add(1, Ordering::Relaxed)
}

pub async fn f(a: &AtomicU64) -> u64 {
    let ticket = ext::Ticket::from_future(work(a));
    ticket.await
}
