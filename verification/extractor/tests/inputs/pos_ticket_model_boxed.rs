// A ticket whose drop has a model is boxed behind a trait object, whose drop the
// translation does not run. A ticket is made only from ticket futures, so its drop runs
// nothing and may be lost.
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
    }

    pub fn boxed(ticket: Ticket) -> Pin<Box<dyn Future<Output = u64>>> {
        Box::pin(ticket)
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
    ext::boxed(first).await
}
