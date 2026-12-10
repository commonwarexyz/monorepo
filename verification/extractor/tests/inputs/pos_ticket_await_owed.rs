// A ticket whose drop has a model is moved into an await. Rust drops it after the await, in
// its finished state, which runs nothing. Its Lean value is the ticket before its first poll,
// whose drop would run what it owed then, so no drop of it follows the await. Until the await
// the future owes its drop.
pub mod ext {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    pub struct Ticket {
        pub reply: Option<u64>,
        pub keep: Vec<u8>,
    }

    impl Ticket {
        pub fn ready(reply: u64) -> Ticket {
            Ticket { reply: Some(reply), keep: Vec::new() }
        }
    }

    impl Future for Ticket {
        type Output = u64;
        fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u64> {
            Poll::Ready(self.reply.unwrap_or(0))
        }
    }
}

pub async fn f(t: ext::Ticket) -> u64 {
    t.await
}
