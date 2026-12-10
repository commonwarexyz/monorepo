// The block hands its ticket to a call that gives back something other than a ticket. Such
// a call could poll the ticket, and a poll tells whether the reply is stored yet. Copies of
// the block that run at different times would then disagree.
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
    let second = ext::Ticket::from_future(async move {
        let seen = std::mem::size_of_val(&first) as u64;
        seen + first.await
    });
    second.await
}
