//! Polling a simulated host task under a world controller.

use super::{Abortable, Handle, MetricHandle, TaskGuard, Tree, cell};
use commonware_utils::channel::oneshot;
use futures::FutureExt as _;
use pin_project::pin_project;
use std::{
    future::Future,
    panic::AssertUnwindSafe,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

/// Keep the failed future pinned until the world can revoke its host. An owning
/// await would drop it as soon as the poll reported the panic.
#[pin_project]
struct WorldTask<F, T> {
    // Close supervision before dropping an unpolled task's captures.
    _guard: TaskGuard,
    #[pin]
    future: Option<Abortable<cell::FutureCell<F>, true>>,
    sender: Option<oneshot::Sender<T>>,
}

impl<F: Future<Output = std::thread::Result<T>>, T> Future for WorldTask<F, T> {
    type Output = std::thread::Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let future = this.future.as_mut().as_pin_mut().unwrap();
        if let Ok(result) = std::task::ready!(future.poll(cx)) {
            let output = result?;
            // As in Handle::init, destroy the future before publishing its output.
            this.future.set(None);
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
        };
        (task, handle)
    }
}
