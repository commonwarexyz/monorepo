// A ticket moved out of a struct into an await is not dropped after it. The other ticket of
// the struct was not awaited and is dropped at the end of the scope.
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

pub struct Pair {
    pub first: ext::Ticket,
    pub second: ext::Ticket,
}

pub async fn f(p: Pair) -> u64 {
    p.first.await
}
