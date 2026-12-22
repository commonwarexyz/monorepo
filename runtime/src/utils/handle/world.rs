//! Polling a simulated host task under a world controller.

use super::{Abortable, Handle, MetricHandle, TaskGuard, Tree, cell};
use commonware_utils::channel::oneshot;
use futures::FutureExt as _;
use pin_project::{pin_project, pinned_drop};
use std::{
    future::Future,
    panic::AssertUnwindSafe,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

/// Keep the failed future pinned until the world can revoke its host. An owning
/// await would drop it as soon as the poll reported the panic.
#[pin_project(PinnedDrop)]
struct WorldTask<F, T> {
    // Close supervision before dropping an unpolled task's captures.
    _guard: TaskGuard,
    #[pin]
    future: Option<Abortable<cell::FutureCell<F>, true>>,
    sender: Option<oneshot::Sender<T>>,
    polled: bool,
}

#[pinned_drop]
impl<F, T> PinnedDrop for WorldTask<F, T> {
    fn drop(self: Pin<&mut Self>) {
        // Once polled, the future owns live work. Keep supervision open through
        // its destruction, including when a host crash drops it between polls.
        let mut this = self.project();
        if *this.polled {
            this.future.set(None);
        }
    }
}

impl<F: Future<Output = std::thread::Result<T>>, T> Future for WorldTask<F, T> {
    type Output = std::thread::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        *this.polled = true;
        let future = this.future.as_mut().as_pin_mut().unwrap();
        // Retain a failed poll for host revocation. On success or cancellation,
        // destroy the future before publishing the result or closing supervision.
        let result = std::task::ready!(future.poll(cx)).ok().transpose()?;
        this.future.set(None);
        if let Some(output) = result {
            let _ = this.sender.take().unwrap().send(output);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: Send + 'static> Handle<T> {
    /// Only the simulated host's user poll can report a panic to its controller.
    /// Cancellation, result delivery and destruction remain under the task guard.
    pub(crate) fn init_world<F>(
        f: F,
        metric: MetricHandle,
        tree: Arc<Tree>,
    ) -> (impl Future<Output = std::thread::Result<()>>, Self)
    where
        F: Future<Output = T> + Send + 'static,
    {
        let cell = cell::FutureCell::new(AssertUnwindSafe(f).catch_unwind());
        let (guard, registration, sender, handle) = Self::register(metric, tree);
        let task = WorldTask {
            _guard: guard,
            future: Some(Abortable::task(cell, registration)),
            sender: Some(sender),
            polled: false,
        };
        (task, handle)
    }
}
