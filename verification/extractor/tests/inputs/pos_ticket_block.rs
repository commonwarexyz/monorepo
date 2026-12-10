// An async block that only waits for a ticket and computes from its reply is as good as a
// ticket: every copy of it gives the same result.
pub mod ext {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    pub struct Ticket {
        pub reply: Option<u64>,
    }

    impl Ticket {
        pub fn ready(reply: u64) -> Ticket {
            Ticket { reply: Some(reply) }
        }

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

pub async fn f() -> u64 {
    let first = ext::Ticket::ready(7);
    let second = ext::Ticket::from_future(async move { first.await + 1 });
    second.await
}
