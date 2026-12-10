// A ticket that is dropped without an await keeps its drop, and so does one that is only
// read through a reference.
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

pub async fn f(t: ext::Ticket, u: ext::Ticket) -> u64 {
    let r = u.reply.unwrap_or(1);
    drop(u);
    t.await + r
}
