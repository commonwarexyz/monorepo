//! Dedicated workers and their launch gate.
//!
//! Each dedicated task runs as the root of its dedicated worker, a solo
//! [`Worker`] with an io_uring ring of its own, on a thread named
//! `iou-dedicated`, through [`Launch::run`].
//!
//! [`Gate`] counts every live dedicated task from before its factory runs
//! until its cleanup and failure publication finish, so shutdown waits for
//! each of them. A spawn whose factory returns after [`Gate::close`] is
//! refused by [`launch`] without starting a thread and dropped unpolled on its
//! caller.

use super::{Launch, Worker};
use crate::iouring::{engine::park::Parker, sched::local::Role};
use commonware_utils::sync::{Condvar, Mutex};
use std::{sync::Arc, thread};

/// Registration and cleanup barrier for dedicated tasks.
#[derive(Default)]
pub(super) struct Gate {
    /// Closure flag and live dedicated-task count, protected by one lock.
    state: Mutex<State>,
    /// Notify shutdown when the last live dedicated task finishes cleanup.
    done: Condvar,
}

/// Dedicated-task registration state that shutdown waits on.
#[derive(Default)]
pub(super) struct State {
    /// Whether shutdown has stopped accepting dedicated tasks.
    pub(super) closed: bool,
    /// Live [`Reservation`]s, one per reserved dedicated task whose factory,
    /// execution, or cleanup has not finished.
    pub(super) live: usize,
}

impl Gate {
    /// Reserve a dedicated task before its factory runs, unless the gate has
    /// closed.
    pub(super) fn reserve(self: &Arc<Self>) -> Option<Reservation> {
        let mut state = self.state.lock();
        if state.closed {
            return None;
        }

        // Closing the gate under this same lock cannot miss an accepted
        // reservation.
        state.live += 1;
        Some(Reservation(self.clone()))
    }

    /// Commit a reserved dedicated launch unless the gate has closed.
    fn commit(&self) -> bool {
        !self.state.lock().closed
    }

    /// Stop accepting dedicated tasks while retaining every existing
    /// reservation, and refuse launches whose factories return afterwards.
    pub(super) fn close(&self) {
        self.state.lock().closed = true;
    }

    /// Wait until every reserved dedicated task has finished its cleanup. Call
    /// after [`Self::close`] so no new reservation can extend the count.
    pub(super) fn wait(&self) {
        let mut state = self.state.lock();
        while state.live > 0 {
            #[cfg(test)]
            super::tests::before_reservation_wait();

            self.done.wait(&mut state);
        }
    }
}

/// Count a reserved dedicated task until its cleanup finishes.
///
/// Retains only [`Gate`], allowing Shared and its storage hold to be released
/// before the count reaches zero.
pub(super) struct Reservation(
    /// Gate whose live count includes this reservation.
    Arc<Gate>,
);

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.live -= 1;
        if state.live == 0 {
            self.0.done.notify_all();
        }
        drop(state);

        #[cfg(test)]
        super::tests::after_release(&*self.0);
    }
}

/// Transfer a reserved dedicated task and its cleanup to a new `iou-dedicated`
/// thread. Returns `Err(launch)` without starting a thread if the dedicated
/// gate has closed, so the caller can abort its subtree and destroy it
/// unpolled. Panics in the caller if the thread cannot be created.
pub(super) fn launch(launch: Launch<Reservation>) -> Result<(), Launch<Reservation>> {
    if !launch.shared.dedicated.commit() {
        return Err(launch);
    }

    #[cfg(test)]
    let launch = super::tests::before_dedicated_launch(launch);

    thread::Builder::new()
        .name("iou-dedicated".into())
        .stack_size(launch.shared.cfg.thread_stack_size)
        .spawn(move || {
            launch.run(|shared, task| {
                let parker = Parker::new();
                let (mut worker, output) =
                    Worker::run(shared.clone(), Role::Solo, parker, None, || task, None)?;

                worker.cleanup();
                worker.result(output)
            });
        })
        .expect("failed to spawn thread");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Gate, State};
    use commonware_utils::sync::MutexGuard;

    impl Gate {
        /// Access the locked gate for white-box tests.
        pub fn state(&self) -> MutexGuard<'_, State> {
            self.state.lock()
        }
    }
}
