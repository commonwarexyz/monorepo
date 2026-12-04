//! Work that a worker releases only once its state is not borrowed.
//!
//! Waking a task, dropping a waker, a result buffer or a request's retired
//! owners, and sending on a channel can all run user code, which may reenter
//! the worker. So nothing does these while the worker's state is borrowed.
//! Whatever holds that borrow (the driver and the waiter table in a service
//! pass, an admission or the release of an observer, the timers, the poll of
//! an operation) appends them to a [`Deferred`] batch, one lane per kind.
//! The worker swaps that batch for an emptied one, releases the borrow, and
//! calls [`Deferred::run`], so a callback that reenters appends to the fresh
//! batch.
//!
//! [`Deferred::run`] is the only drain and empties the lanes in a fixed
//! order: wakes, waker drops, outputs, retired resources, then detached sync
//! completions and forwarded results. A channel receiver therefore learns of
//! a completion only after the request's owners are destroyed. Each item runs
//! under [`Panics::run`], which retains the first panic in the worker's
//! [`Panics`] and leaks later payloads, so one panicking callback cannot cut
//! the batch short.

use super::request::{RequestOutput, RetiredResources};
use crate::{Error, iouring::panics::Panics};
use commonware_utils::channel::oneshot;
use std::task::Waker;

/// Sync completion notification published outside the worker's borrow.
pub type Completion = (oneshot::Sender<Result<(), Error>>, Result<(), Error>);

/// I/O result forwarded to another thread, including any returned buffers or descriptors.
pub type OperationResult = (
    oneshot::Sender<Result<RequestOutput, Error>>,
    Result<RequestOutput, Error>,
);

/// Callbacks and resources collected while the worker's state is borrowed and
/// run once it is not.
///
/// A worker alternates two batches, so callbacks can append to the one in its
/// state while it drains the other. Each vector retains its capacity.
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

    /// Run each callback independently, retaining failures until cleanup
    /// finishes. The caller must hold no borrow of the worker's state.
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
