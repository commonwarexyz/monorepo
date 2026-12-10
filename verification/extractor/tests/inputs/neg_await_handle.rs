// The awaited value keeps the mutable borrow inside its type. The await changes the counter
// and uses the value up, so nothing is left to read the counter back from.
pub mod ext {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    pub struct Counter {
        pub n: u64,
    }

    pub struct Next<'a> {
        pub c: &'a mut Counter,
    }

    impl Counter {
        pub fn next(&mut self) -> Next<'_> {
            Next { c: self }
        }
    }

    impl Future for Next<'_> {
        type Output = u64;
        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<u64> {
            self.c.n += 1;
            Poll::Ready(self.c.n)
        }
    }
}

pub async fn f(s: &mut ext::Counter) -> u64 {
    let a = s.next().await;
    let b = s.next().await;
    a + b
}
