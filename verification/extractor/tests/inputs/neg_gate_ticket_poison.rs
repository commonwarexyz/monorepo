// A call that is not generated takes a ticket and a future that does work of its own, and
// returns a ticket. It could make that ticket from the future, and each copy would do the work.
pub mod ext {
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

    pub fn poison<F: Future<Output = u64>>(t: Ticket, _bad: F) -> Ticket {
        t
    }
}

use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(t: ext::Ticket, a: &AtomicU64) -> ext::Ticket {
    ext::poison(t, async move { a.fetch_add(1, Ordering::SeqCst) })
}
