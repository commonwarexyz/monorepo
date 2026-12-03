//! Callbacks and owners that a worker releases outside its local borrow, and
//! the accumulator that retains the first failure among them.

use super::request::{RequestOutput, RetiredResources};
use crate::Error;
use commonware_utils::channel::oneshot;
use std::{
    any::Any,
    mem,
    panic::{AssertUnwindSafe, catch_unwind},
    task::Waker,
};

/// Sync completion notification published outside Local.
pub type Completion = (oneshot::Sender<Result<(), Error>>, Result<(), Error>);

/// I/O result forwarded to another thread, including any returned buffers or descriptors.
pub type OperationResult = (
    oneshot::Sender<Result<RequestOutput, Error>>,
    Result<RequestOutput, Error>,
);

/// Panic payload reported after mandatory worker cleanup.
pub type Panic = Box<dyn Any + Send + 'static>;

/// Retain the first panic while allowing the remaining cleanup to run.
///
/// Later payloads are leaked because their destructors may panic. An unclaimed
/// first payload is also leaked when this accumulator is dropped, including
/// during an existing unwind.
#[derive(Default)]
pub struct Panics {
    /// First failure, held until the worker can report it.
    first: Option<Panic>,
}

impl Panics {
    /// Run a task poll or destructor, returning `None` if it panics.
    ///
    /// Cancellation can destroy the user future during polling, so both paths need
    /// this boundary. The caller must release worker borrows before invoking it.
    pub fn contain<T>(f: impl FnOnce() -> T) -> Option<T> {
        cfg_if::cfg_if! {
            if #[cfg(feature = "loom")] {
                // Loom reports a violation by panicking, and containing that
                // panic would hide it, so loom builds let every panic through.
                let result: std::thread::Result<T> = Ok(f());
            } else {
                let result = catch_unwind(AssertUnwindSafe(f));
            }
        }
        match result {
            Ok(output) => Some(output),
            Err(panic) => {
                // Payload destruction can also run user code. A secondary panic
                // cannot escape this task boundary or replace a worker failure.
                if let Err(secondary) = catch_unwind(AssertUnwindSafe(|| drop(panic))) {
                    mem::forget(secondary);
                }
                None
            }
        }
    }

    /// Run a callback without letting its panic interrupt cleanup.
    pub fn run(&mut self, f: impl FnOnce()) {
        if let Err(panic) = catch_unwind(AssertUnwindSafe(f)) {
            self.retain(panic);
        }
    }

    /// Retain the first payload and leak any later ones.
    pub fn retain(&mut self, panic: Panic) {
        if self.first.is_none() {
            self.first = Some(panic);
        } else {
            mem::forget(panic);
        }
    }

    /// Take the retained panic.
    pub fn take(&mut self) -> Option<Panic> {
        self.first.take()
    }

    /// Whether a failure is retained.
    #[inline]
    pub const fn failed(&self) -> bool {
        self.first.is_some()
    }
}

impl Drop for Panics {
    fn drop(&mut self) {
        mem::forget(self.first.take());
    }
}

/// Callbacks and resources detached from Local before running user code.
///
/// A worker alternates two batches so callbacks can append to Local without
/// borrowing the batch currently being drained. Each vector retains its capacity.
#[derive(Default)]
pub struct Deferred {
    /// Notifications of I/O completion, timer expiry, or worker closure.
    wakes: Vec<Waker>,
    /// Wakers whose registrations were replaced or cancelled.
    drops: Vec<Waker>,
    /// Results whose observation has ended.
    outputs: Vec<RequestOutput>,
    /// Buffers and descriptors no longer used by the kernel.
    resources: Vec<RetiredResources>,
    /// Detached sync notifications without I/O output.
    completions: Vec<Completion>,
    /// Forwarded I/O output or worker-closure errors.
    results: Vec<OperationResult>,
}

impl Deferred {
    /// Whether the batch contains no callbacks or owners to release.
    pub const fn is_empty(&self) -> bool {
        self.wakes.is_empty()
            && self.drops.is_empty()
            && self.outputs.is_empty()
            && self.resources.is_empty()
            && self.completions.is_empty()
            && self.results.is_empty()
    }

    /// Defer the wake of `waker`.
    #[inline]
    pub fn push_wake(&mut self, waker: Waker) {
        self.wakes.push(waker);
    }

    /// Defer the wakes of `wakers`.
    #[inline]
    pub fn extend_wakes(&mut self, wakers: impl IntoIterator<Item = Waker>) {
        self.wakes.extend(wakers);
    }

    /// Defer the destruction of `waker`.
    #[inline]
    pub fn push_drop(&mut self, waker: Waker) {
        self.drops.push(waker);
    }

    /// Defer the destruction of `wakers`.
    #[inline]
    pub fn extend_drops(&mut self, wakers: impl IntoIterator<Item = Waker>) {
        self.drops.extend(wakers);
    }

    /// Reserve room for at least `additional` more deferred destructions of
    /// wakers, so that deferring that many does not reallocate.
    #[inline]
    pub fn reserve_drops(&mut self, additional: usize) {
        self.drops.reserve(additional);
    }

    /// Defer the destruction of `output`, whose observation has ended.
    #[inline]
    pub fn push_output(&mut self, output: RequestOutput) {
        self.outputs.push(output);
    }

    /// Defer the destruction of `resources`, which the kernel no longer uses.
    #[inline]
    pub fn push_resources(&mut self, resources: RetiredResources) {
        self.resources.push(resources);
    }

    /// Defer the publication of a detached sync's completion.
    #[inline]
    pub fn push_completion(&mut self, completion: Completion) {
        self.completions.push(completion);
    }

    /// Defer the publication of a forwarded I/O result.
    #[inline]
    pub fn push_result(&mut self, result: OperationResult) {
        self.results.push(result);
    }

    /// Run each callback independently, retaining failures until cleanup finishes.
    /// The caller must release all Local borrows before invoking this method.
    pub fn run(&mut self, panics: &mut Panics) {
        for waker in self.wakes.drain(..) {
            panics.run(|| waker.wake());
        }
        for waker in self.drops.drain(..) {
            panics.run(|| drop(waker));
        }
        for output in self.outputs.drain(..) {
            panics.run(|| drop(output));
        }
        for resources in self.resources.drain(..) {
            panics.run(|| drop(resources));
        }

        // Publish results after releasing the completed requests' owners.
        for (sender, output) in self.completions.drain(..) {
            panics.run(|| {
                let _ = sender.send(output);
            });
        }
        for (sender, output) in self.results.drain(..) {
            panics.run(|| {
                let _ = sender.send(output);
            });
        }
    }
}

/// Lane accessors for tests that inspect a batch.
#[cfg(test)]
pub mod tests {
    use super::*;

    impl Deferred {
        /// Deferred wakes.
        pub const fn wakes_mut(&mut self) -> &mut Vec<Waker> {
            &mut self.wakes
        }

        /// Deferred waker destructions.
        pub const fn drops_mut(&mut self) -> &mut Vec<Waker> {
            &mut self.drops
        }

        /// Deferred output destructions.
        pub const fn outputs_mut(&mut self) -> &mut Vec<RequestOutput> {
            &mut self.outputs
        }

        /// Deferred resource destructions, read through a shared batch.
        pub const fn resources(&self) -> &[RetiredResources] {
            self.resources.as_slice()
        }

        /// Deferred resource destructions.
        pub const fn resources_mut(&mut self) -> &mut Vec<RetiredResources> {
            &mut self.resources
        }

        /// Deferred sync completions.
        pub const fn completions_mut(&mut self) -> &mut Vec<Completion> {
            &mut self.completions
        }

        /// Deferred forwarded results.
        pub const fn results_mut(&mut self) -> &mut Vec<OperationResult> {
            &mut self.results
        }
    }
}
