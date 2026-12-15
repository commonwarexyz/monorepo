//! The registry of dedicated workers, which counts each worker from its
//! reservation until its cleanup finishes, so shutdown can wait for them.

#[cfg(test)]
use super::tests;
use commonware_utils::sync::{Condvar, Mutex};
use std::sync::Arc;

/// Registration and cleanup barrier for dedicated workers.
#[derive(Default)]
pub(super) struct Workers {
    /// Registration gate and count protected by the same lock.
    pub(super) state: Mutex<WorkerCount>,
    /// Notify shutdown when the last registered worker finishes cleanup.
    idle: Condvar,
}

/// Dedicated workers that shutdown must still wait for.
#[derive(Default)]
pub(super) struct WorkerCount {
    /// Whether shutdown has stopped accepting new workers.
    pub(super) closed: bool,
    /// Accepted workers whose factories, execution, or cleanup have not finished.
    pub(super) active: usize,
}

impl Workers {
    /// Reserve a worker before its factory runs, unless registration has closed.
    pub(super) fn reserve(self: &Arc<Self>) -> Option<ActiveWorker> {
        let mut state = self.state.lock();
        if state.closed {
            return None;
        }

        // Closing registration under this same lock cannot miss an accepted launch.
        state.active += 1;
        Some(ActiveWorker(self.clone()))
    }

    /// Stop accepting workers while retaining every existing registration.
    pub(super) fn close(&self) {
        self.state.lock().closed = true;
    }

    /// Wait until every accepted worker has finished runtime cleanup.
    /// Call after [`Self::close`] so no new reservation can extend the count.
    pub(super) fn wait(&self) {
        let mut state = self.state.lock();
        while state.active != 0 {
            self.idle.wait(&mut state);
        }
    }
}

/// Count an accepted worker until its runtime cleanup finishes.
///
/// Retains only [`Workers`], allowing Shared and its storage hold to be released
/// before the worker count reaches zero.
pub(super) struct ActiveWorker(
    /// Registry whose active count includes this reservation.
    pub(super) Arc<Workers>,
);

impl Drop for ActiveWorker {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.active -= 1;
        if state.active == 0 {
            self.0.idle.notify_all();
        }
        drop(state);

        #[cfg(test)]
        tests::after_release(&self.0);
    }
}
