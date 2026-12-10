// A ticket type built by a struct literal around a future that changes an atomic.
pub mod ext {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    pub struct Ticket<F>(pub F);

    impl<F: Future<Output = ()> + Unpin> Future for Ticket<F> {
        type Output = ();
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            Pin::new(&mut self.0).poll(cx)
        }
    }
}

use std::sync::atomic::{AtomicU64, Ordering};

pub fn f(a: &'static AtomicU64) -> ext::Ticket<std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>> {
    let fut = async move {
        a.fetch_add(1, Ordering::Relaxed);
    };
    ext::Ticket(Box::pin(fut))
}
