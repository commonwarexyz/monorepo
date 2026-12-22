//! Abort if a panic escapes a runtime task or worker.

/// Guard one synchronous call. An application can still catch an unwind inside it.
/// Never hold this guard across a suspension point, where cancellation is normal.
#[inline(always)]
pub(crate) fn run<T>(f: impl FnOnce() -> T) -> T {
    struct Abort;

    impl Drop for Abort {
        fn drop(&mut self) {
            std::process::abort();
        }
    }

    let guard = Abort;
    let output = f();
    std::mem::forget(guard);
    output
}

// Tokio catches both poll and cancellation panics, including on tasks that
// never ran. Protect the complete task before handing ownership to Tokio.
#[cfg(panic = "unwind")]
mod unwind {
    use pin_project::{pin_project, pinned_drop};
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };

    #[pin_project(PinnedDrop)]
    pub(super) struct Guarded<T>(#[pin] pub(super) Option<T>);

    #[pinned_drop]
    impl<T> PinnedDrop for Guarded<T> {
        fn drop(self: Pin<&mut Self>) {
            // Destroy the pinned value in place, including on cancellation.
            super::run(|| self.project().0.set(None));
        }
    }

    impl<F: Future> Future for Guarded<F> {
        type Output = F::Output;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            super::run(|| self.project().0.as_pin_mut().unwrap().poll(cx))
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<F> Guarded<F> {
        pub(super) fn invoke<T>(mut self) -> T
        where
            F: FnOnce() -> T,
        {
            super::run(self.0.take().unwrap())
        }
    }
}

#[inline]
pub(crate) fn task<F: Future>(future: F) -> impl Future<Output = F::Output> {
    #[cfg(panic = "unwind")]
    {
        unwind::Guarded(Some(future))
    }
    #[cfg(panic = "abort")]
    {
        future
    }
}

/// A blocking job can also be discarded without running during shutdown.
#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub(crate) fn job<T>(f: impl FnOnce() -> T) -> impl FnOnce() -> T {
    #[cfg(panic = "unwind")]
    {
        let guarded = unwind::Guarded(Some(f));
        move || guarded.invoke()
    }
    #[cfg(panic = "abort")]
    {
        f
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn spawn_blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    tokio::task::spawn_blocking(job(f))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod tests;
