// An async block that only reads tickets, except that it makes a future it never awaits. That
// future owns a value whose drop runs code, so dropping it would run once per copy of the
// ticket.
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

pub struct Bomb(&'static AtomicU64);

impl Drop for Bomb {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn f(a: &'static AtomicU64, t: ext::Ticket) -> ext::Ticket {
    let b = Bomb(a);
    ext::Ticket::from_future(async move {
        let _unawaited = async move {
            let _keep = b;
        };
        t.await
    })
}
