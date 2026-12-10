// Two tickets whose drop has a model are held across an await. The drop of a ticket runs
// nothing, so the future owes no drop for them there, and the order of their drops does not
// matter.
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

    impl Future for Ticket {
        type Output = u64;
        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u64> {
            Poll::Ready(self.reply.unwrap_or(0))
        }
    }
}

pub async fn f() -> u64 {
    let first = ext::Ticket::ready(1);
    let second = ext::Ticket::ready(2);
    let third = ext::Ticket::ready(3);
    let a = first.await;
    let b = second.await;
    a + b + third.await
}
