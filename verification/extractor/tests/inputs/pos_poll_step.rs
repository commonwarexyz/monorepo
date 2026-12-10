// A hand-written poll outside a coroutine: one poll step of the pinned future, which comes back
// written back, and the task context is no Lean value (poll.rs).
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

pub fn f<F: Future<Output = u64>>(fut: Pin<&mut F>, cx: &mut Context<'_>) -> u64 {
    match fut.poll(cx) {
        Poll::Ready(v) => v,
        Poll::Pending => 0,
    }
}
